# Runbook — the monitoring stack on `edge1`

Deploying Prometheus, Alertmanager, Grafana and their exporters onto `edge1`,
colocated with the edge stack until TENANT_1
(`ghost-platform-docs/14-hetzner-migration-programme.md` §3.1), and verifying
the three mitigations that ride with that collocation: cgroup bounds on both
compose stacks' containers, Grafana bound to the private address only, and a
heartbeat wired to an external dead-man's switch.

`edge1` is `46.225.95.167` (private `10.20.1.10`), a `cx23` in `nbg1`. Every
`ssh`/`scp` below uses the platform owner's key, `~/.ssh/id_ed25519_hetzner`.
Run every workstation command from the root of a `branchLeft/shared-infra`
checkout, same convention as `RUNBOOK-edge.md`.

## What has to be true first

`RUNBOOK-edge.md` must already be deployed and running -- this runbook adds a
second Compose stack beside it, does not create the host, and assumes
`branchleft-compose@.service`, Docker and `/usr/local/sbin/branchleft-deploy`
are already installed.

**Select the hcloud project first.** The lookups below ask hcloud, so its active context
must be the one for the project that holds the server. Which of your contexts that is
is not recorded here. List them, read the name, then select it, each as its own paste:

```bash
hcloud context list
```

```bash
read -r HCLOUD_CONTEXT
```

```bash
hcloud context use "${HCLOUD_CONTEXT}"
```

```bash
EDGE1_IPV4=$(hcloud server ip edge1)
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  systemctl is-active branchleft-compose@edge &&
  test -x /usr/bin/python3 &&
  echo ready'
```

Expect `active` then `ready`. `python3` is what
`stack/render_alertmanager_config.py` runs under -- see "Colocation cgroup
bounds" below for why that script exists at all.

A `failed` reading here is not proof the edge stack is down. The unit carries
no `ExecStop`, so a restart -- whether it succeeds or fails -- never runs
`docker compose down`; whatever the most recent `docker compose up -d`
attempt started is still running, healthy or not. Check `docker ps --filter
label=com.docker.compose.project=edge` on the host before treating `failed`
as an outage.

## Colocation cgroup bounds -- the sizing arithmetic and where it actually lives

The amendment accepted onto this story asks for `MemoryMax` and `CPUWeight`
bounds on the CrowdSec and Prometheus units so that neither can starve the
other.

**Where the real containment lives is not the systemd units.**
`branchleft-compose@edge`/`@monitoring` are `Type=oneshot` running `docker
compose up -d`, which detaches and exits the moment the containers are
created -- dockerd then runs each container in its own sibling scope under
`system.slice`, not nested inside the calling unit's cgroup. A `MemoryMax` or
`CPUWeight` set on the unit therefore bounds the `docker compose` CLI
invocation and this stack's `ExecStartPre` script, not Caddy, CrowdSec,
Prometheus or any of the other five containers. The systemd drop-ins below
are still installed -- `systemctl show` on them is part of the amendment's
literal acceptance text, and they are a real (if narrow) backstop on whatever
does run inside that cgroup -- but they are not what makes the mitigation
real. **The actual per-process containment is `mem_limit`/`cpu_shares` set
directly on each service in both `compose.yml` files** -- Docker's own
per-container `HostConfig`, applied at container creation regardless of
which process asked for it, so it holds whether or not the containers are
cgroup-descendants of the systemd unit that started them.

**Worst-case memory, per doc 14 §3.1's own arithmetic plus this story's
additions:**

| Component               | Worst case  | Stack      |
| ----------------------- | ----------- | ---------- |
| Caddy                   | 100 MB      | edge       |
| CrowdSec agent          | 150 MB      | edge       |
| AppSec + CRS            | 400 MB      | edge       |
| **edge subtotal**       | **650 MB**  |            |
| Prometheus              | 500 MB      | monitoring |
| Alertmanager            | 50 MB       | monitoring |
| Grafana                 | 250 MB      | monitoring |
| node_exporter           | 30 MB       | monitoring |
| blackbox_exporter       | 30 MB       | monitoring |
| cAdvisor                | 200 MB      | monitoring |
| **monitoring subtotal** | **1060 MB** |            |

Doc 14's own figure (1.2-1.8 GB of 4 GB) predates this story's exporters,
cAdvisor and Grafana; 650 MB + 1060 MB = 1710 MB is the like-for-like update.
OS, Docker and sshd overhead (300-400 MB per doc 14) sits outside every
container's cgroup by construction.

**Per-container `mem_limit`s, committed in each `compose.yml`:**

- `edge`: Caddy `256m` (~2.5x the 100 MB worst case), CrowdSec `1024m`
  (~1.9x the combined 550 MB agent+AppSec+CRS worst case, headroom for
  rule-set growth during a real attack) -- 1280 MB committed.
- `monitoring`: `768+128+128+64+384+64+64+256 = 1856 MB` committed (Prometheus,
  Alertmanager, ntfy, Karma, Grafana, node_exporter, blackbox_exporter, cAdvisor
  in that order).

1280 + 1856 = 3136 MB of 4096 MB committed across every container ceiling,
leaving 960 MB (23%) for OS/Docker/sshd overhead and burst above any single
container's own limit -- comfortably above the 300-400 MB doc 14 estimates
needs there. The systemd drop-ins' `MemoryMax` (`1536M` edge, `2048M`
monitoring) are set above each stack's own container-limit total for the
same reason: whatever they do bound should never be the thing that trips
first.

**`cpu_shares` (containers) and `CPUWeight` (systemd units) are both
asymmetric, for the same reason.** Doc 14 §3.1 names what separating the
hosts would buy that collocation does not get for free: "an Alertmanager
that can still evaluate and dispatch" while the edge is CPU-saturated.
`edge`'s two containers total `1024` shares (Caddy `768`, CrowdSec `256` --
CrowdSec's bouncer is `appsec_fail_open`, so under pressure it is designed to
be the one that degrades, not Caddy's TLS termination and reverse-proxying).
`monitoring`'s six containers total `2048` shares (Prometheus `1024`,
Alertmanager `512`, Grafana `256`, node_exporter `128`, blackbox_exporter
`64`, cAdvisor `64` -- weighted so the evaluate-and-dispatch chain wins first
call on whatever CPU is available). `2048:1024` is the same `2:1` ratio the
systemd drop-ins' `CPUWeight=200`/`CPUWeight=100` express -- implemented
twice, once where the amendment's text points and once where it actually
takes effect, so that when the two stacks compete for a saturated CPU,
Prometheus keeps evaluating rules and Alertmanager keeps dispatching. That is
what lets the Watchdog heartbeat (§11 below) keep firing through an edge
incident rather than only after it.

**Verified locally** (not on `edge1` -- this workstation has no `10.20.1.10`
to bind, so only the container-creation half of each stack could be brought
up): `docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.CPUShares}}'`
against every container in both stacks read back exactly the bytes and
shares above. The host-side verification in step 10 below is the same check,
plus the one thing this workstation cannot show: that the containers are
_not_ nested under either systemd unit's cgroup.

## Why every `rsync` here carries `--no-owner --no-group --chmod`

`-a` implies `-p`, `-o` and `-g`, and the last two take effect because the
receiving side is `root`. A plain `rsync -av` therefore reproduces the
_workstation's_ file modes and uid/gid on the host -- and every container in
both stacks reads its config through a bind mount **as the container-side
user**, not as root.

That combination has already broken a deploy. `hetzner/monitoring/stack/prometheus/prometheus.yml`
is written by `pnpm run render` (a Vitest file snapshot), which left it `0600` in
one workstation checkout. Git records `100644` and cannot see the difference --
it tracks only the executable bit -- so the mode is invisible to review, to
`git status` and to CI, which checks out its own copy at `0644`. `rsync -av`
copied `0600 uid=501 gid=20` onto `edge1`, where uid 501 does not exist, and
Prometheus (running as `nobody`) crash-looped on

```
Error loading config (--config.file=/etc/prometheus/prometheus.yml) ... permission denied
```

`--no-owner --no-group` drops the meaningless workstation uid/gid, and
`--chmod=u=rwX,go=rX` sets modes on the receiving side rather than copying
them -- `0644` for files, `0755` for directories -- **regardless of what the
source happens to carry**. It also repairs a destination file that is already
wrong, which `--no-perms` does not: `--no-perms` leaves an existing file's mode
untouched, so it would not have fixed the host.

The `--chmod=u=rwX,go=rX` spelling is deliberate. The `--chmod=D755,F644` form
is rsync 3.0 syntax, and macOS still ships rsync 2.6.9, which rejects it with
`Invalid argument passed to --chmod`.

Nothing in either `stack/` directory is secret -- `alertmanager.yml.tmpl` holds
placeholders, and the real secrets live in `/etc/branchleft/monitoring.env` and
in the rendered `alertmanager.yml`, which is generated on the host and never
copied. See §7's note on that file's ownership.

## 1. Copy the updated edge stack (metrics endpoints + cgroup containment)

`hetzner/edge/render.ts` and `hetzner/edge/stack/compose.yml` already carry
this PR's edge-side changes: Caddy's own Prometheus metrics on `:9091`,
CrowdSec's built-in metrics moved off its default `127.0.0.1` via
`PROMETHEUS_LISTEN_ADDR=0.0.0.0` onto `:6060`, both published at
`10.20.1.10:<port>` only, and the `mem_limit`/`cpu_shares` from the section
above. Copy it, but **do not restart yet** -- step 6 restarts once, after the
cgroup drop-in below is also in place, so `edge` does not need reloading
twice. `$EDGE1_IPV4` is set under "What has to be true first" above; re-set
it first if you are entering here independently.

```bash
rsync -av --delete --no-owner --no-group --chmod=u=rwX,go=rX \
  -e 'ssh -i ~/.ssh/id_ed25519_hetzner' \
  hetzner/edge/stack/ root@"$EDGE1_IPV4":/opt/branchleft/edge/ &&
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'chown -R root:root /opt/branchleft/edge/'
```

## 2. Provision the Alertmanager submission credential

**The `alerts@` mailbox is created by the `mail_reconcilers` role, not by
hand.** Its `mailboxes` step runs `provision_mailboxes.py` on mx1 and creates
`alerts@branchleft.co.uk` if it is missing, with its copy-forward to `rob@`.
An existing mailbox is left as it is. See
`ansible/roles/mail_reconcilers/README.md` ("The guard") for how the step is
requested.

The credential is still a hand step. `mail/provision/provision_website_submission_credential.py`
provisions one submission-only SMTP credential per invocation, parameterised by
`SEND_AS_LOCAL`, `CREDENTIAL_LABEL` and `APP_PASSWORD_DESCRIPTION` (see
`mail/provision/61-provision-blog-submission-credential.sh` for the pattern
this follows). It authenticates into the `alerts@` mailbox, so that mailbox
must exist first, which the role's `mailboxes` step ensures.

```bash
scp -i ~/.ssh/id_ed25519_hetzner -r mail/provision/. root@mx1.branchleft.co.uk:/root/mail-provision
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk '
  chmod +x /root/mail-provision/*.sh /root/mail-provision/*.py &&
  /root/mail-provision/64-provision-alerting-submission-credential.sh'
```

The trailing `/.` is load-bearing -- without it a recursive copy nests the tree
inside the existing directory and the _old_ scripts run, printing `no-op` and
looking like success. See `mail/RUNBOOK-mx1-provision.md`.

**`SMTP_USERNAME` is `alerts@branchleft.co.uk`, the full address**, not the
local part: Stalwart's `must_match_sender` rejects a submission whose
authenticated identity does not match the `From:`, and `monitoring/render.ts`
renders `smtp_from: 'alerts@branchleft.co.uk'`. `SMTP_PASSWORD` is the secret
the script records under the `alerting-submission` label -- see
`mail/RUNBOOK-mx1-provision.md`'s "Alerting submission credential".

`alerts@` copies inbound mail to `rob@` only, and carries no second redirect to
an address off mx1 -- one is the cap, and the reasoning is in
`mail/RUNBOOK-mx1-provision.md#mailbox-provisioning`. **This is not a mitigated
gap, it is an accepted one:** alert email is submitted _through_ mx1, so when
mx1 is down no alert mail is sent at all, and no Sieve rule on that host could
have helped either. `ALERT_RECIPIENT_EMAIL` being off-mx1 covers a different
case -- mx1 up, the alerting mailbox unreachable or unread. `MailHostDown`
(§8) gives Prometheus a rule that _fires_ on an mx1 outage, visible to anyone
reading `/api/v1/alerts` or the Alertmanager UI directly, and -- together with
`AlertEmailDeliveryFailing`, which fires on the delivery failure itself rather
than on the mx1 probe -- is also routed to the `mailhost-deadman` receiver
(`renderAlertmanagerTemplate()`), a Healthchecks.io `/fail` ping that does not
transit mx1, _in addition to_ the mx1-routed `email` receiver. The circularity
that used to strand exactly these two alertnames is closed: they still submit
through the `email` route (and still lose that copy while mx1 is down), but
they also reach somewhere that does not depend on the path they are reporting
as broken. The Watchdog heartbeat in 11 remains the only thing that catches a
total loss of the monitoring stack itself -- neither new alert can fire if
Prometheus is not evaluating rules at all -- which is why 12's second proof is
still not optional.

This step, the mailbox decision and the resulting credential are all
platform-owner-gated -- mx1 is live production mail.

## 3. Write the stack's secrets on the host

`/etc/branchleft/monitoring.env` is what `branchleft-compose@monitoring`
loads for stack secrets (`EnvironmentFile=-/etc/branchleft/%i.env` in the
shared unit template), and it is also what
`render_alertmanager_config.py` reads to produce `alertmanager.yml` -- see
that script's docstring for why Alertmanager's own config format cannot read
an environment variable itself, unlike Caddy's `{env.X}`.

| Variable                     | Used by                                                                                  | Where the value comes from                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SMTP_USERNAME`              | Alertmanager (via the render script)                                                     | Step 2's submission credential                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `SMTP_PASSWORD`              | Alertmanager (via the render script)                                                     | Step 2's submission credential                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `HEALTHCHECKS_PING_URL`      | Alertmanager (via the render script)                                                     | The Healthchecks.io check's ping URL (PR's handover steps)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `ALERT_RECIPIENT_EMAIL`      | Alertmanager (via the render script)                                                     | A mailbox someone actually reads -- not mx1, so the mx1-circularity dead-man's-switch reasoning (doc 14 §9.2) does not apply to routine alert delivery too                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `MAILHOST_PING_URL`          | Alertmanager (via the render script)                                                     | A second, dedicated Healthchecks.io check's `/fail` endpoint -- hitting `/fail` marks it down immediately rather than waiting for a missed heartbeat. Routed to by `MailHostDown` and `AlertEmailDeliveryFailing` only (see `mailhost-deadman` in `renderAlertmanagerTemplate()`), never by anything else                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `GRAFANA_ADMIN_PASSWORD`     | Grafana (native `GF_SECURITY_ADMIN_PASSWORD`)                                            | Generated fresh, stored in the password manager                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `STALWART_PROMETHEUS_SECRET` | Prometheus (via the render script, as the `stalwart` job's `basic_auth` `password_file`) | `/opt/stalwart/.env` on mx1, minted by `mail/provision/30-deploy-stalwart.sh` -- see `mail/RUNBOOK-mx1-prometheus-metrics.md`. **The one row here that is not fatal when absent**: the render script warns on stderr and removes any stale file, Prometheus starts normally, and the `stalwart` target reports `down` until it is set                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `SNDS_DATA_URL`              | `snds/collect_snds_metrics.py`, run by `snds-collector.timer` (§14)                      | A complete SNDS **Automated Data Access** URL, access key embedded in its query string -- the whole URL is the secret, which is why the collector never prints it. Generated from the SNDS portal's automated-access page (§14) and **expiring 30 days later**, so this is a monthly chore, not a set-once credential. `SNDSAccessLinkExpiringSoon` (`render.ts`) fires at 25 days to make it a scheduled one rather than an outage. A stale or absent URL fails only the collector's own run (the previous reputation textfile is left in place, per that script's docstring) and drives `snds_collector_last_run_success` to 0, which `SNDSCollectorFailing` picks up within the hour. **Deliberately not the OAuth bearer token** the same portal page also offers: that lives ~8h with no `refresh_token`, which cannot serve a 6-hourly unattended collector at all |

**This step now writes five secrets, not four -- `MAILHOST_PING_URL` is as
required as the other three Alertmanager variables.**
`render_alertmanager_config.py` raises `ValueError` on any missing or blank
placeholder variable and runs as this stack's systemd `ExecStartPre`, so a
restart with `MAILHOST_PING_URL` absent from `/etc/branchleft/monitoring.env`
fails the unit start outright -- the monitoring stack does not come up
degraded, it does not come up at all. On a host already running the
pre-this-PR stack, write this variable into the file **before** restarting
into the new `stack/` contents (step 7b); restarting first and writing the
secret after leaves the stack down for the gap in between. `$EDGE1_IPV4` is
set under "What has to be true first" above; re-set it first if you are
entering here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  test -f /etc/branchleft/monitoring.env && grep -c . /etc/branchleft/monitoring.env || echo "absent"'
```

`absent` means there is nothing to lose. Anything else: edit the file in
place rather than overwriting it.

The values are written by the `monitoring_stack` Ansible role, which the edge1
playbook runs on each gated apply. The role creates `/etc/branchleft`
and `/etc/branchleft/monitoring.env` if they are absent, closes the file to
`root:root 0600` before any value is written, and writes these keys, each on
its own line, leaving the other keys in place:

- `SMTP_USERNAME`, `SMTP_PASSWORD`, `HEALTHCHECKS_PING_URL`,
  `ALERT_RECIPIENT_EMAIL`, `MAILHOST_PING_URL`, `GRAFANA_ADMIN_PASSWORD`
  (a change to any of these restarts the stack, if it is enabled)
- `SNDS_DATA_URL` (read by the SNDS collector only; a change does not restart
  the stack). It comes from the `monitoring_stack_snds_data_url` key of
  `/etc/branchleft/host-inputs.json`; step 14 rotates it there, and nothing
  writes this line by hand.

The owner supplies each value from the password manager. Nothing generates
one. `GRAFANA_ADMIN_PASSWORD` is read by Grafana only when it first creates its
database, so changing it later rewrites this file and restarts the stack, but
does not change the live Grafana password. The four `NTFY_` keys are written by
the `ntfy_pager` role, which runs before `monitoring_stack`, into their own file,
`/etc/branchleft/ntfy-pager.env` (one path has one writer; the unit's drop-in
loads that file after `monitoring.env`, and a `NTFY_` line in both takes the
value from the later one). Once that file holds a value for all four keys,
`monitoring_stack` removes any `NTFY_` line from `monitoring.env`, and it writes
the `branchleft_pager_route_configured` gauge (0 when the pager file is missing or
lacks a key), which the `NtfyPagerDisabled` alert fires on. And
`STALWART_PROMETHEUS_SECRET` is not written by either role: it keeps its own
hand step below. The gated run that applies the role is an owner step, not a
command an agent runs.

**How the role restarts the stack.** It compares a fingerprint of everything
the unit runs from (the eight stack files, the monitoring drop-in, the
renderer, the pager's `ntfy-pager.env`, and this file without its
`SNDS_DATA_URL` line) with a stamp it
writes only after a restart was read back as active. When they differ and the
unit is enabled, it restarts the unit, whatever state the unit is in. A unit
that is not enabled is left alone: step 7a is its first start. A run that
fails anywhere leaves the stamp old, so the next run restarts. **The first
gated run on a host that has no stamp and an enabled, running unit restarts the
whole alert stack once (`--force-recreate`, a few seconds with no scraping),
even when nothing changed.** That is expected, and the second run of the same
commit reports zero changes. **The same single restart follows a hand write**:
the `STALWART_PROMETHEUS_SECRET` block below (or any other hand edit of the
secrets file except its `SNDS_DATA_URL` line) changes the hashed file, so the
first role run after it restarts the stack once, even when the role's own inputs
are unchanged. The role's README, "Restart", has the detail.

**The role runs on edge1.** The edge1 playbook wires `monitoring_stack`. The role writes the six keys above from the host's inputs on each gated apply. No hand block writes them.

**Rotating one of the six keys.** Each key has one runnable path. It changes that key only in `/etc/branchleft/host-inputs.json`, asks for the new value at a hidden prompt, and reads the file back. It prints the key name and a byte count, never the value. Run it on edge1 with a terminal (`ssh -t`), once per key, as the key you are rotating:

```bash
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_smtp_username'
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_smtp_password'
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_healthchecks_ping_url'
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_alert_recipient_email'
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_mailhost_ping_url'
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'python3 /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set monitoring_stack_grafana_admin_password'
```

The tool needs the host's inputs file to exist already (placed once at bootstrap; it stops with `no-file` otherwise) and refuses to run as anyone but root. Do not run it with `--replace` between a `--set` and the gated apply: the fill step reads the live files, which still hold the old value. The path before the first apply of a commit that holds the tool is in `ansible/roles/host_inputs/README.md`, "Bootstrap and rotation".

The rotated line reaches `monitoring.env` only at the next gated apply of `monitoring_stack` (owner step). That apply writes the key, and a changed key restarts the stack once (`SMTP_*`, `HEALTHCHECKS_PING_URL`, `ALERT_RECIPIENT_EMAIL`, `MAILHOST_PING_URL` and `GRAFANA_ADMIN_PASSWORD`; a changed `SNDS_DATA_URL` does not). Check the file's shape afterwards with the command below.

`STALWART_PROMETHEUS_SECRET` is not one of the six. Its own hand block is below.

Check the file's shape without printing it:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  ls -l /etc/branchleft/monitoring.env && grep -c . /etc/branchleft/monitoring.env'
```

Expect `-rw------- 1 root root`. Do not print the file.

**`STALWART_PROMETHEUS_SECRET` is a hand step and stays one.** Replace only
that key, and never with a `>` redirect, which would overwrite the file and
every key the role wrote. Read the value from `/opt/stalwart/.env` on mx1 as
`mail/RUNBOOK-mx1-prometheus-metrics.md` describes. The `>>` append in that
runbook adds a second line when the key already exists, so use this block for a
rotation. It builds the new file beside the old one, checks the new file, and
only then moves it over the old one, so a failed run leaves the old file
untouched and removes its temporary file. The new file is created under a
`umask` of `077`, so it is `root:root 0600`:

<!-- interim-hand-block: s3-stalwart-block -->

```bash
read -rs STALWART_SECRET
printf '%s' "$STALWART_SECRET" | ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  umask 077
  f=/etc/branchleft/monitoring.env
  t=$f.tmp
  trap "rm -f $t" EXIT
  val=$(cat)
  if [ -z "$val" ]; then echo "FAILED: refusing to write an empty STALWART_PROMETHEUS_SECRET" >&2; exit 1; fi
  if [ ! -f "$f" ]; then echo "FAILED: $f is absent; write it with the block above first" >&2; exit 1; fi
  { grep -v "^STALWART_PROMETHEUS_SECRET=" "$f" || [ $? -eq 1 ]; } > "$t" &&
    printf "STALWART_PROMETHEUS_SECRET=%s\n" "$val" >> "$t" &&
    [ "$(grep -c "^STALWART_PROMETHEUS_SECRET=" "$t")" = 1 ] &&
    [ "$(sed -n "s/^STALWART_PROMETHEUS_SECRET=//p" "$t" | wc -c | tr -d " ")" = "$(( $(printf %s "$val" | wc -c) + 1 ))" ] &&
    mv "$t" "$f" &&
    echo "OK: STALWART_PROMETHEUS_SECRET replaced, $(printf %s "$val" | wc -c | tr -d " ") bytes, exactly one line" ||
    { echo "FAILED: monitoring.env was NOT updated -- see the error above" >&2; exit 1; }'
unset STALWART_SECRET
```

Expect `OK: STALWART_PROMETHEUS_SECRET replaced, N bytes, exactly one line`
**and exit 0**. `OK` is printed only after the move succeeded. Then the stack
reads the new value on its next restart (step 7b).

## 4. Copy the monitoring stack directory onto the host

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering here independently.

**The `monitoring_stack` role makes this copy on each gated apply.** It delivers
the same files with the same modes, from the same directory. It never deletes, unlike
the `rsync --delete` this step used to run, so a file removed from the repository
stays on a host the role has converged, and must be removed by hand. No command in
this step is typed by hand.

**This copy alone changes nothing in the running stack.** Prometheus and
Alertmanager both read their config only from what is on disk when their
container starts. Prometheus's reload endpoint is disabled outright -- this
stack does not pass `--web.enable-lifecycle`, so `POST /-/reload` is refused
and there is no way to make it pick up a new file short of restarting it.
Alertmanager's own reload mechanism does not help either: the file it would
reload is `alertmanager/alertmanager.yml`, which only a restart's `ExecStartPre`
writes -- there is nothing on disk to reload until that has run. All three
mounts -- `prometheus.yml`, `alerts.yml`, `alertmanager.yml` -- are `:ro`, so the
bytes on disk change the instant the copy finishes while the running containers
go on serving whatever they last read. The change is not deployed until `systemctl restart
branchleft-compose@monitoring` runs, in step 7 below -- first-time bring-up
starts it there for the first time; every later update to this directory
restarts it the same way, in step 7's "Updating an already-running stack".

`render_alertmanager_config.py` writes `alertmanager/alertmanager.yml` on the
host, which does not exist in the committed tree, and the copy does not touch it.
Step 7's `ExecStartPre` runs `render_alertmanager_config.py` before every start,
first or otherwise, so the restart in step 7 is what writes it.

**Note: `alertmanager/alertmanager.yml` must remain owned by uid 65534.** See
`render_alertmanager_config.py` — Alertmanager runs as `nobody` and a bind mount
is read as the container-side user, so a root-owned file becomes unreadable.

## 5. Install the systemd cgroup drop-ins

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering here independently.

The `monitoring_stack` role installs `monitoring.override.conf` into
`branchleft-compose@monitoring.service.d/` as `override.conf`, `root:root` mode
`0644`, and it reloads systemd when that file changed. The `edge_stack` role
installs the edge drop-in, `edge.override.conf`, the same way. The edge1 playbook
runs both roles on each gated apply, so no command in this step is typed by hand.

The role does not restart `edge`, and it does not start `monitoring`.

Neither drop-in takes effect until the affected unit next starts or
restarts -- step 6 does that for `edge`, and step 7's first-ever start does
it for `monitoring`.

## 6. Restart the edge stack

One restart picks up everything queued since step 1: the metrics endpoints,
the `mem_limit`/`cpu_shares` containment, and the systemd drop-in installed
in step 5. `$EDGE1_IPV4` is set under "What has to be true first" above;
re-set it first if you are entering here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'systemctl restart branchleft-compose@edge'
```

No new image and no `branchleft-deploy` invocation -- every change since the
digest currently running is Compose- or systemd-config-only. Do this before
step 8 below, or the `caddy` and `crowdsec` scrape targets read as `down`
for a reason unrelated to this stack.

## 7. Start or restart the monitoring unit

First-time bring-up enables and starts the unit (7a). Every later change
under `hetzner/monitoring/stack/` -- a rules edit, a new scrape target, an
Alertmanager template change, an image bump -- is made by the `monitoring_stack`
role on each gated apply, which copies and then restarts the unit (step 3, "How
the role restarts the stack"); 7b is the by-hand restart. The unit is already
enabled, so 7b never runs `enable` again.

### 7a. First-time bring-up

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  systemctl enable branchleft-compose@monitoring &&
  systemctl start branchleft-compose@monitoring'
```

`ExecStartPre` runs `render_alertmanager_config.py` before `docker compose
up`; a missing or blank secret in `/etc/branchleft/monitoring.env` fails the
unit start with the exact variable name, before any container starts.

`render_alertmanager_config.py` writes `alertmanager.yml` `0600` and chowns it
to uid 65534, the `nobody` the Alertmanager image runs as. The mode alone would
lock out the only process the file exists for -- a bind mount is read as the
container-side user however the file was written -- and widening the mode to
`0644` instead would expose an SMTP password to every other account on the
host. Ownership is the narrower of the two fixes.

**Step 5 is a hard precondition for this step, not just tidiness.** The shared
unit template loads `/etc/branchleft/%i.image.env` with no leading dash, so
systemd fails the start on a missing pin file before `ExecStartPre` runs at
all. This stack pins all six images inline and resolves no `${IMAGE}`, so
`branchleft-deploy` refuses to write that pin -- correctly, since nothing would
read it. `monitoring.override.conf` resets `EnvironmentFile=` for this instance
to close that gap. Starting the unit without the drop-in installed fails with:

```
branchleft-compose@monitoring.service: Failed to load environment files: No such file or directory
```

which names nothing. It has one cause: the drop-in is not installed. A missing
or blank `/etc/branchleft/monitoring.env` cannot produce it -- the drop-in
re-adds that file with a leading dash precisely so the failure comes from
`ExecStartPre` or from Compose, naming the variable.

### 7b. Updating an already-running stack

Run this immediately after step 4's copy -- the copy on its own has changed
nothing, per step 4's note above. `$EDGE1_IPV4` is set under "What has to be
true first" above; re-set it first if you are entering here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'systemctl restart branchleft-compose@monitoring'
```

Once the `monitoring_stack` role runs on a host, the role does this restart
itself: it restarts the enabled unit when the fingerprint of its inputs differs
from the stamp (step 3, "How the role restarts the stack"), so a gated run
replaces steps 4 and 7b together. A hand restart does not write the stamp, so
the next gated run restarts the unit once more; that is harmless.

A plain restart reruns `ExecStartPre`, so `alertmanager.yml` is regenerated
from the current template and secrets. It also recreates every container --
but only because `monitoring.override.conf` overrides the template's
`ExecStart` to add `--force-recreate`; the shared unit template on its own
recreates only the service whose _resolved_ Compose definition changed
(branchLeft/shared-infra#171), which a bind-mounted file's contents never
are. Without that override this restart would regenerate `alertmanager.yml`
on disk and leave every running container, `alertmanager` included, still
serving what it read at its last start -- `prometheus.yml` and `alerts.yml`
are read fresh from what step 4 just wrote only because `--force-recreate` is
there to force it. `enable` is not repeated -- it is idempotent but pointless
once the unit is already enabled -- and the systemd drop-in install (step 5)
only needs re-running when a drop-in file itself changes, not for an ordinary config
update.

Then verify with step 8, and read its note on `/api/v1/targets` before
trusting the first response: immediately after any restart it reads
`health: "unknown"` for every target, because no scrape has completed yet.

## 8. Verify the stack is up

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering this section independently -- every check below
reuses it.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  docker ps --filter label=com.docker.compose.project=monitoring'
```

Expect eight containers, each reading `Up (healthy)`: `prometheus`,
`alertmanager`, `ntfy`, `karma`, `grafana`, `node-exporter`,
`blackbox-exporter`, `cadvisor`.

Every one of them has a health check, so the health state is part of the
answer. `Up (health: starting)` is normal for up to about a minute after a
start or restart (`grafana` is the slowest): wait, then run the command again.
A bare `Up` with no health field, or `(unhealthy)`, is a failure. A bare `Up`
means the host is running an older Compose definition than the committed
one; `(unhealthy)` means the container is running but its check is failing.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -L 9090:127.0.0.1:9090 root@"$EDGE1_IPV4" -N &
curl -s http://127.0.0.1:9090/api/v1/targets | python3 -m json.tool | grep -E '"job"|"health"'
```

**Run this twice, a few seconds apart, and trust the second result.**
Immediately after any restart (7a's first start or 7b's update restart)
every target answers with correct labels but `health: "unknown"`, because
the first scrape has not completed yet -- a single post-restart query reads
as though nothing is up. This warm-up window is specific to
`/api/v1/targets`; `/api/v1/rules` answers correctly as soon as Prometheus
itself is up, with no such delay, so do not apply the same caution there.

Expect `prometheus`, `alertmanager`, `caddy`, `crowdsec`, `website`,
`cadvisor`, `blackbox_http` (nine targets, one per `sites.ts` hostname),
`blackbox_mail` (five targets on `mx1.branchleft.co.uk`: 25 and 587 read the
SMTP banner; 465, 993 and 8443, the mailgun shim's Caddy endpoint, complete a
TLS handshake), `stalwart` (Stalwart's own
Prometheus exporter on `mx1`, over HTTPS on 443), `release_watcher` (the
release watcher's `.prom` file on `raw.githubusercontent.com`, every two
minutes), `tenant_image` (the newest attested tenant image's `.prom` file on the
same host, every two minutes, read by `TenantImageBehind`; no `expected_up`, for
the same reason as `release_watcher`), the `node` target for
`edge1`, `db1` and `ops1`, and the `mysqld` target for `db1` all `up`. All of those carry
`expected_up: 'true'` -- a sustained `down` on any of them pages within 5
minutes via `HostOrServiceDown`. `website` is the contact-form send-failure
counter on `app1` (`render.ts`'s `WEBSITE_METRICS_PORT`). `blackbox_http`'s
and `blackbox_mail`'s labels are what catch the exporter itself being down --
a dead exporter runs no probe, so there is no `probe_success` series for
`BlackboxProbeFailed` or `MailHostDown` to see; those alerts instead cover a
live exporter reporting a failed probe, on `probe_success` rather than `up`.

Judge a mail port by its banner or a completed TLS handshake, never by a connect
that succeeds: a scan-banned source or a dead backend still completes the TCP
handshake and then closes. For the same reason a probe from a
source that is itself banned proves nothing in either direction; read the result
on the host, or from a second source address.

`blackbox_object_storage` is one target: the Hetzner Object Storage endpoint
`hel1.your-objectstorage.com`, probed over HTTPS through blackbox_exporter's
`http_object_storage` module. It carries `expected_up: 'true'` and should read
`up`. The module counts a 403 from the bare endpoint as up, because the service
refuses anonymous requests there by design. A `down` here means the connection
was refused or timed out, which `ObjectStorageProbeFailed` pages on after 15
minutes.

Only `node` for `app1` is expected `down`: it carries `expected_up: 'false'`
(see `render.ts`'s `MONITORED_NODE_HOSTS` docstring). A `down` target with `expected_up: 'true'` in its labels is the
only one worth investigating -- but an `up` target with `expected_up: 'false'`
is worth one too: `ExpectedDownTargetAnswering` pages on exactly that, because
it is the label going stale in the other direction (a target shipped and
nobody flipped it), the shape that hid the `db1` `mysqld_exporter` crash loop
for four days.

`db_t1_replica` is the migration replica's mysqld_exporter on `db-t1`, read
through `db1`'s tunnel on `10.20.1.20:9105`
(`provision/45-install-db-tunnel.md`). It carries `expected_up: 'false'`, and
reads `down`, until that tunnel is installed and the label flipped. It exists
only for the length of the migration.

`release_watcher` is the odd one out: it reads a file from GitHub's
raw-content host (`ghost_release_watcher_last_success_timestamp_seconds`, kept
on the `state/release-watcher` branch of `branchLeft/ghost-platform`), carries
no `expected_up` label on purpose, and so is not in the list above;
`render.md#the-release-watcher-scrape-path` says why. A `down` there is read at 24
hours by `TargetDownUnmarked`, and `ReleaseWatcherStale` is the alert that
matters.

`release_held` is read the same way: the held-release gauge on the
`state/release-held` branch of `branchLeft/ghost-platform`, with no `expected_up`
label. It is present only while a Ghost release is held back. `GhostReleaseHeld`
(warning) is the daily email for as long as the hold lasts. `GhostReleaseHeldNew`
(page) is the one page, sent only in the first 45 minutes after that version was
first recorded as held. A `down` on this target is read by `TargetDownUnmarked`, not
as a held release.

`stalwart` is the one target here whose credential is not in this repo and
not in the container image. It is `basic_auth` with a `password_file`, written
onto the host by `render_alertmanager_config.py` from
`STALWART_PROMETHEUS_SECRET` in `/etc/branchleft/monitoring.env` before every
start -- so `stalwart` reporting `down` while every other target is `up` is
almost always that variable, not mx1. Two further things about it are
deliberate and will look wrong at a glance:

- **The target is an IP address, not `mx1.branchleft.co.uk`.** mx1 publishes
  an AAAA record and Stalwart's access-control rule admits only edge1's public
  IPv4, so a scrape that resolves the name and reaches for the AAAA first is
  refused with a `421`. `tls_config.server_name` carries the hostname so
  certificate verification is unaffected, and `instance` is relabelled back to
  the hostname, which is what appears in an alert.
- **`421` is what a _wrong_ source gets, and `401` a wrong credential.** If
  this target is down, `curl` from `edge1` itself before suspecting mx1: a
  `421` from anywhere else proves only that the pin works.

Two alert rules read metrics this stack already scrapes rather than a new
target: `AlertEmailDeliveryFailing` reads `alertmanager_notifications_failed_total`
from the `alertmanager` job above -- it fires on a failed email delivery
attempt, not on the process being unreachable, which is exactly what
`HostOrServiceDown` cannot see. `RateLimitDeclinesSustained` reads Caddy's
own `caddy_rate_limit_declined_requests_total` from the `caddy` job -- see
`render.ts`'s comment on the rule for why it excludes the keyless
zone-aggregate series and the Docker bridge range. Only `AlertEmailDeliveryFailing`
(and `MailHostDown`) route to the `mailhost-deadman` receiver in addition to
`email`, per the rewritten circularity note above -- `RateLimitDeclinesSustained`
is an ordinary `warning`, which routes to the on-host mailbox only (see "Alerts
that stay on mx1" below), unrelated to the mx1 circularity this PR closes.

`AppSecFailingOpen` says the edge is serving requests the AppSec checker did not
inspect (`appsec_fail_open`, `RUNBOOK-edge.md` section 10b). It reads
`crowdsec_appsec_lapi_requests_failures_total` from the `caddy` job: the Caddy
bouncer counts every AppSec call that errored or timed out, and serves the
counter once the rendered Caddyfile sets `enable_caddy_metrics`. CrowdSec's own
metrics cannot carry this signal -- a stopped CrowdSec has no metrics port, so
`up{job="crowdsec"}` says the process is gone but not how much traffic went
through uninspected -- and a log-derived counter would need a log shipper this
stack does not have. The rule is `increase(...[5m]) > 5` held `for: 10m`, so it
fires about 15 minutes after the checker stopped and stays silent for a restart
or a stall under five minutes. It routes as `owner_action` (warning to the
off-host mailbox), not as a page: the edge is serving and the ban list and
throttle still hold. It does not count a checker that answers 401 or 500 (also
fail-open, not a transport failure). Not yet proven in the lab with CrowdSec
stopped on a running edge: `alert_rules_test.yml` proves the rule, the lab run
proves the counter moves.

`RateLimitDeclinesSustained` fires only when one key has kept being declined for
30 minutes running (`increase(...[10m]) > 0` held `for: 30m`, so a burst has to
last more than 20 minutes). An internet scanner that trips the throttle is the
expected case, and CrowdSec bans it within minutes (a 4h ban), after which the
declines stop and the alert stays silent. The `crowdsec` job on `:6060` exposes
only aggregate decision counts (`cs_active_decisions` has `reason`, `origin` and
`action` labels, no address), so a key with an active ban cannot be subtracted
in PromQL; the persistence window is the stand-in. When it does fire, the key
declined for half an hour without being banned: on `edge1`, read
`cscli decisions list` for that address (an owner step) and the access log for
what it asks for, then ban it by hand or raise the zone's budget. Absence of
the alert does not mean no declines: a short burst that is banned is meant to
stay quiet, and the counter itself still records it.

`mysqld` being `up` is necessary and not sufficient -- the exporter answers
with a full 200 and `mysql_up 0` when it cannot read MySQL, which is the state
`db1` was in for four days. Check the metric, not the target:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'curl -s --get http://127.0.0.1:9090/api/v1/query --data-urlencode "query=mysql_up"'
```

Expect a single series with value `1`. `MySQLUnreachable` alerts on this, so a
`0` here is already paging; two series briefly after an `expected_up` flip is
the pre-flip series inside the staleness window and is not a fault.

A total loss of the monitoring stack itself -- not just one service on it --
cannot page through `HostOrServiceDown`: the evaluator that would fire it
dies with it. §11 below verifies the mechanism that actually catches that
case, the `Watchdog` heartbeat's external dead-man's switch.

## 9. Verify Grafana is private-only

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering this section independently.

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://"$EDGE1_IPV4":3000/  # from the workstation, over the public address
```

Expect a connection failure or timeout, never an HTTP response -- Compose
publishes Grafana on `10.20.1.10:3000` only, and `10.20.1.10` does not route
from the public internet.

```bash
EDGE1_PRIVATE_IPV4=$(hcloud server describe edge1 -o format='{{(index .PrivateNet 0).IP}}')
ssh -i ~/.ssh/id_ed25519_hetzner -L 3000:"$EDGE1_PRIVATE_IPV4":3000 root@"$EDGE1_IPV4" -N &
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3000/login
```

Expect `200`, reached only through the tunnel. Confirm the registry side too:

```bash
grep -R "grafana\|$EDGE1_PRIVATE_IPV4" sites/sites.ts hetzner/edge/stack/caddy/Caddyfile
```

Expect no match in either file -- Grafana carries no hostname, no Caddy
route and no public listener anywhere in this repository.

## 10. Verify the cgroup containment reaches the containers

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering this section independently.

**The systemd unit properties, for completeness -- but this alone proves
nothing about the containers** (see "Colocation cgroup bounds" above):

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  systemctl show -p MemoryMax -p CPUWeight branchleft-compose@edge.service &&
  systemctl show -p MemoryMax -p CPUWeight branchleft-compose@monitoring.service'
```

Expect `MemoryMax=1610612736` (1536M) / `CPUWeight=100` for `edge`, and
`MemoryMax=2147483648` (2048M) / `CPUWeight=200` for `monitoring`. This
reports the unit's _configured_ property whether or not any container
process actually sits in that cgroup, so a pass here is not evidence the
mitigation reached anything -- it only confirms the drop-in loaded.

**The real check -- per-container limits, read from each container's own
`HostConfig`:**

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  for c in $(docker ps --filter label=com.docker.compose.project=edge -q) \
           $(docker ps --filter label=com.docker.compose.project=monitoring -q); do
    docker inspect "$c" --format \
      "{{.Name}}: Memory={{.HostConfig.Memory}} CPUShares={{.HostConfig.CPUShares}}"
  done'
```

Expect (bytes): `caddy` `268435456`/`768`, `crowdsec` `1073741824`/`256`,
`prometheus` `805306368`/`1024`, `alertmanager` `134217728`/`512`, `grafana`
`402653184`/`256`, `node-exporter` `67108864`/`128`, `blackbox-exporter`
`67108864`/`64`, `cadvisor` `268435456`/`64`. A `0`/`0` on any container
means its `mem_limit`/`cpu_shares` did not make it into the compose file
that shipped, not that the systemd bound is compensating for it -- there is
no compensation.

**Confirm the containers are genuinely not nested under either systemd
unit's cgroup** (the reason the check above is necessary at all, not just
belt-and-braces):

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  CADDY_PID=$(docker inspect --format "{{.State.Pid}}" \
    $(docker ps --filter label=com.docker.compose.project=edge --filter label=com.docker.compose.service=caddy -q)) &&
  cat /proc/$CADDY_PID/cgroup &&
  systemctl show -p ControlGroup branchleft-compose@edge.service'
```

Expect the container's cgroup path to read something like
`0::/system.slice/docker-<container-id>.scope` and the unit's `ControlGroup`
to read `/system.slice/branchleft-compose@edge.service` -- two different,
sibling paths under `system.slice`, not one nested inside the other. The unit
is `Type=oneshot` with `RemainAfterExit=yes`, so once `docker compose up -d`
has returned it owns no process and may own no cgroup either: an empty
`ControlGroup=` is a pass of the same kind, and means the `MemoryMax` bounds a
cgroup that does not exist. If a
future Docker/systemd upgrade changes this and the container's path _does_
start with the unit's path, the systemd-level bound has started doing real
work and this section is due a rewrite -- but do not assume that from a
version bump alone; re-run this check.

## 11. Verify the heartbeat is wired to the dead-man's switch

`$EDGE1_IPV4` is set under "What has to be true first" above; re-set it
first if you are entering here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -L 9093:127.0.0.1:9093 root@"$EDGE1_IPV4" -N &
curl -s http://127.0.0.1:9093/api/v2/alerts | python3 -m json.tool | grep -A3 '"alertname": "Watchdog"'
```

Expect an active `Watchdog` alert with `status.state: "active"`. Then check
Alertmanager actually dispatched it to the heartbeat receiver rather than
only evaluating it:

```bash
curl -s http://127.0.0.1:9093/api/v2/status | python3 -m json.tool | grep -A2 lastNotificationTime
```

On the Healthchecks.io side: the check named in the PR's handover steps
should show "Last ping" within the last couple of minutes and never move to
"Late" or "Down" while the stack is healthy.

**Sizing the check.** The ping period is the `repeat_interval` of the Watchdog
route in the rendered Alertmanager config (`1m` at the time of writing, in
`render.ts` and `stack/alertmanager/alertmanager.yml.tmpl`; the render tests
fail above 5 minutes). Set the check's period to that same value. Set its grace
to a margin above the period: grace must exceed the longest gap between pings
seen in the check's ping log while the stack is healthy, so read that log
before fixing the grace. Suggestion, not verified: a grace of 3 times the
period as the starting point. The ping URL is a secret: it lives only in the
host's monitoring env file and the rendered `alertmanager.yml`, which is
gitignored and mode 0600. Never paste it into a ticket, a log or a chat.

## 12. The proof standard

A `200`/`204` proves an HTTP endpoint answered, not that an alert reaches a
human or that a real silence is caught. This estate's standard, same as
`RUNBOOK-edge.md`'s detect-only verification, is a real delivery and a real
alarm:

1. **A real alert via mx1.** Trigger `HostDiskSpaceLow` or similar by hand
   (`amtool alert add alertname=ManualTest severity=critical --alertmanager.url=http://127.0.0.1:9093`
   over the tunnel from step 11) and confirm an email actually arrives at
   `ALERT_RECIPIENT_EMAIL`, not only that Alertmanager's API reports it
   dispatched.
2. **A real dead-man alarm.** `systemctl stop branchleft-compose@monitoring`
   no longer stops anything -- the unit carries no `ExecStop`, so a stop
   marks it inactive and leaves every container running. Take the stack
   itself down with Compose directly
   (`docker compose --project-directory /opt/branchleft/monitoring -p monitoring down`)
   and confirm Healthchecks.io moves the check to "Late" and then "Down"
   and sends its own alert -- without that, the amendment's heartbeat
   requirement is unverified, not satisfied. Bring it back with `systemctl
restart branchleft-compose@monitoring`, not `systemctl start`: systemd
   still considers the unit active, so `start` would no-op, while `restart`
   always reruns `ExecStart` regardless. Confirm the check recovers.

Both are owner-executed, one-time, real-world proofs -- listed in the PR's
handover steps rather than performed by CI or by an agent.

## 13. Rolling back

Same shape as `RUNBOOK-edge.md` §12: restore the previous `stack/` from git,
re-copy, restart. `$EDGE1_IPV4` is set under "What has to be true first"
above; re-set it first if you are entering here independently -- this is
the section most likely to be entered mid-incident, days after the deploy.

A rollback is a revert that restores `hetzner/monitoring/stack` to
`<PREVIOUS_MERGED_SHA>`, merged to `main` the usual way, followed by the gated
apply of edge1. That apply copies the same files and restarts the unit by
fingerprint (step 3). No hand command is part of it.

If the rollback also needs to undo an edge-side change (the metrics endpoints
or the cgroup containment), revert `hetzner/edge/stack` the same way: the gated
apply delivers it, and `systemctl restart branchleft-compose@edge` (step 6) makes
it take effect.

## 14. Deploy the SNDS complaint-rate collector

`snds/collect_snds_metrics.py` is copied to the host as part of step 4's copy of
`hetzner/monitoring/stack/` (it lives under that directory). This
section is everything specific to it on top of that: the automated-access
URL, node-exporter's textfile-collector mount, and the systemd timer that
actually runs it.

**One writer of `SNDS_DATA_URL`: read this before you rotate the URL.** The
`monitoring_stack` role (`ansible/roles/monitoring_stack`) writes the
`SNDS_DATA_URL` line of `/etc/branchleft/monitoring.env` from the
`monitoring_stack_snds_data_url` key of `/etc/branchleft/host-inputs.json` on
every gated apply, and it restarts nothing for that line. That key is the only
place a rotation changes. Nothing writes the line in `monitoring.env` by hand any
more: the next apply would put back whatever the key holds, and the collector
would then fail without warning.

**First, generate an automated-access URL.** Sign in to the SNDS portal at
`https://sendersupport.olc.protection.outlook.com/snds/` as the registered
sender, open **View Data**, and follow "View or change your automated access
settings". Enable the feature; the page then shows two URLs, one for the data
report and one for IP status, each carrying an access key in its query
string. Take the **data** URL.

**Why this and not the OAuth bearer token.** The same page also documents a
REST API behind an OAuth 2.0 bearer token. That token lives about 8 hours and
Microsoft issues no `refresh_token` for it, so it cannot keep a 6-hourly
unattended collector authenticated: a human would have to re-authenticate
several times a day, for ever. The collector ran that way until
the collector was found failing -- every run failed within hours of each manual
renewal, and the reputation data it was supposed to be watching read as
_silent_ rather than as _clean_ for two weeks before anyone noticed. The
automated-access URL expires every 30 days instead, which is a cadence a
person can actually keep.

**The URL is the credential.** It grants download of the account's SNDS data
to anyone holding it, so it is handled exactly like the passwords beside it:
typed at a hidden prompt on the host, never pasted into a terminal that logs, an
issue, a PR, or a chat; kept in `/etc/branchleft/host-inputs.json` (`root:root`,
`0600`); and delivered into `monitoring.env` by the role. The collector never
prints it -- every error path redacts both the whole URL and the key alone before
anything reaches the journal. `$EDGE1_IPV4` is set under "What has to be true
first" above; re-set it first if you are entering this section independently --
every command below reuses it.

Run the seeding tool on edge1. It asks for the URL at a hidden prompt (`-t` gives
it a terminal), so the URL never reaches a command line, shell history or `ps`,
on either machine. The tool is in the checkout the host's last apply pulled, at
`/var/lib/pull-trigger/current`.

```bash
ssh -t -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py \
  --host edge1 --set monitoring_stack_snds_data_url
```

Expect `set monitoring_stack_snds_data_url (N bytes) in
/etc/branchleft/host-inputs.json` **and exit 0**. Check `N` against the URL's
real length in bytes: it is the one confirmation that does not involve printing
the credential back, and it catches a truncated paste. Any failure before the
rename means the file was not changed and the key still holds the old link -- which, if you have
just re-enabled automated access, is already invalidated. The tool changes only
this key. It refuses a file that is missing, not `root:root 0600`, not one JSON
object or holding a key outside edge1's row, and it refuses an empty answer; it
writes the new file beside the old one, renames it over the old one, then reads
the result back. A failed read-back is the one exception to the line above: the
new file is already in place and the old one is not restored. The tool prints
`inspect it` and exits non-zero, so inspect the file before the apply. It never prints the
value, and it prints the key name only. Do not run it with `--replace` or without
`--set` between a rotation and the apply that delivers it: that fills the file
from the live `monitoring.env`, which still holds the old URL.

**The new URL reaches the collector at the next gated apply, not at once.** The
apply of edge1 runs on a push to `main` and waits for approval; no manual or
scheduled run reaches a host. Until it has run, `monitoring.env` and the
collector keep the old link. The apply restarts nothing for this line:
`snds-collector.service` reads the file fresh on its next scheduled run, unlike
Alertmanager's secrets, which need a stack restart. A stale or absent URL fails
only that one run. Three alerts cover the gap, and they fire at different times on
purpose: `SNDSCollectorFailing` within the hour (off
`snds_collector_last_run_success`, rewritten every run);
`SNDSAccessLinkExpiringSoon` at 25 days, _before_ the link dies; and
`SNDSCollectorStale` at 36 hours as the backstop for a collector that is not
running at all. §8's target-verification list has no entry for any of them, since
this does not run as a Prometheus scrape target -- see "What this stack
deliberately does not do" below.

**Rotating it, every 30 days.** Disable and re-enable automated access on that
same portal page (Microsoft issues a new link only that way; re-enabling
immediately invalidates the old one), run the command above with the new URL, and
make sure a push to `main` and the approval of edge1's apply follow, because that
apply is what delivers it. Nothing else needs updating: the collector notices the
URL changed, restarts its own 30-day clock, and `SNDSAccessLinkExpiringSoon`
clears on the next scrape. It tracks this by storing a SHA-256 of the URL --
never the URL -- in `snds-link-state.json` beside the textfile output.

**Then install the timer.** Not covered by step 5: step 5 installs only
`*.override.conf` drop-ins for units this stack's template already defines, and
`snds-collector.service`/`.timer` are standalone units of their own.

```bash
scp -i ~/.ssh/id_ed25519_hetzner \
  hetzner/monitoring/systemd/snds-collector.service \
  hetzner/monitoring/systemd/snds-collector.timer \
  root@"$EDGE1_IPV4":/etc/systemd/system/ &&
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  systemctl daemon-reload &&
  systemctl enable --now snds-collector.timer'
```

**Node-exporter needs its textfile-collector directory to exist before it
next starts**, or the mount is empty and the metric families below simply do
not appear -- not an error, just silent absence, indistinguishable at a
glance from a collector that has not run yet.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  install -d -m 0755 -o root -g root /var/lib/branchleft/snds-exporter'
```

Do this before step 7's restart of the monitoring stack, so node-exporter's
bind mount (`compose.yml`) resolves against a real directory on first start
rather than Docker creating an empty one that then needs a container
recreation to pick up.

**Verify.**

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  systemctl start snds-collector.service &&
  systemctl status snds-collector.service --no-pager &&
  cat /var/lib/branchleft/snds-exporter/snds.prom &&
  cat /var/lib/branchleft/snds-exporter/snds_collector_health.prom'
```

A successful run prints `collect_snds_metrics: wrote N IP record(s)`;
`snds.prom` carries `snds_collector_last_success_timestamp_seconds` at or
near the current time, and `snds_collector_health.prom` carries
`snds_collector_last_run_success 1` beside the link's first-seen timestamp.
The two files are deliberately separate: a failing run rewrites the health
one and leaves the reputation one exactly as it was, so the last real
reading survives a failure without the failure being invisible. Then confirm Prometheus is reading it back through
node-exporter, over the tunnel from step 8:

```bash
curl -s --get http://127.0.0.1:9090/api/v1/query \
  --data-urlencode 'query=snds_collector_last_success_timestamp_seconds'
```

Expect one series with a recent value. `snds_complaint_rate` and
`snds_reputation_status` only appear once SNDS has actually listed an IP with
that data -- an empty result for either on a freshly-registered sender is not
a fault, `time() - snds_collector_last_success_timestamp_seconds` moving is
the proof the pipeline itself works end to end.

If the run instead prints `collect_snds_metrics: fetch failed: expected the
SNDS CSV/plain-text feed, got what looks like an HTML page` and exits
non-zero, that is a real fault, not the quiet-day case above: the endpoint
answered with something other than the feed (a login, consent, or
portal-side error page), the previous textfile is left untouched, and the
timestamp does _not_ advance. Re-check the automated-access URL and the
portal session before assuming the collector itself regressed. A run that
instead prints `HTTP 404 -- the automated-access link is expired or was
never valid, or SNDS simply has no data for the requested day` is reporting
Microsoft's own ambiguity, not guessing: that one status code covers both,
so check the link's age (`SNDSAccessLinkExpiringSoon`, or the first-seen
gauge in the health textfile) before concluding which it is.

## 15. Deploy node_exporter to ops1 and prove HostOrServiceDown covers it

### 15a. Install node_exporter on ops1

Same shape as "5. Provision a host that has no public address" in
`RUNBOOK-provision-host.md`, reached
through the `edge1` jump host — `$EDGE1_IPV4` is set there; re-set it first if
entering here independently. **Native binary, not a Compose service**:
The native install is the `node_exporter` role (`ansible/roles/node_exporter`),
applied by ops1's gated pull, not a hand copy. The role's own README explains why
the exporter is native: ops1 runs `app-host-isolation.sh`'s `DOCKER-USER` policy,
which drops every forwarded packet to the subnet with no carve-out for this host,
and a published container port is forwarded traffic. A process bound to the
host's own private address and reached over `INPUT` is not.

There is no command to run by hand here. The step is the gate approval of
the ops1 pull once the role is on `main`. After that apply, read the result on
ops1: `systemctl is-active node_exporter.service` prints `active`, and the
exporter listens on `10.20.1.50:9100`. If the role refuses with `no address in
10.20.1.0/24` or with a mount at or above 70 percent, stop and fix the host;
the role does not reconcile either of those.

### 15b. The firewall rule this does not need, stated rather than left silent

There is deliberately no Hetzner Cloud Firewall change and no
`branchleft_docker_user_policy.sh` edit in this delivery. Both are already
proven not to be needed, not merely assumed:

- **Hetzner's firewall filters the public interface only**
  (`hetzner-host/firewalls.ts`'s own header, and "5. Provision a host that has
  no public address" in `RUNBOOK-provision-host.md`) — private-network traffic, including
  `edge1` → `ops1:9100`, is never evaluated against it.
- **`DOCKER-USER` only sees forwarded traffic** ("6. Confine tenant containers
  on each app host" in `RUNBOOK-provision-host.md`) — a native process delivered via `INPUT` is
  outside its scope entirely, which is the whole reason 15a installs
  node_exporter natively rather than as a fourth Compose service on this
  host.

Confirm this rather than trust it, over the tunnel from 15c below once the
scrape target exists:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" "iptables -t filter -S DOCKER-USER"
```

Expect the same four rules "6. Confine tenant containers on each app host" in
`RUNBOOK-provision-host.md` documents (the metadata drop, the subnet drop, no `db1` accept for this host,
the conntrack accept) — unchanged by this section, because nothing in it
touched that chain.

### 15c. Deploy the updated scrape config and reload

Standard config-only redeploy of the monitoring stack, the same as any other
`render.ts` change: the `monitoring_stack` role copies it and restarts the unit
on the gated apply (step 3, "How the role restarts the stack"; 7b is the
by-hand restart).

### 15d. Verify

Over the tunnel from step 8 above:

```bash
curl -s --get http://127.0.0.1:9090/api/v1/query --data-urlencode 'query=up{host="ops1"}'
```

Expect one series, value `1` — the exporter answering, labelled
`expected_up="true"`. A `0` or an empty result means 15a or 15b needs
re-checking before going further.

A flip of a host's `expectedUp` needs its own diff because the two suites each
prove half of it: `render.test.ts` proves the scrape config attaches the label,
and `alert_rules_test.yml` proves the rules fire on a hand-written series
carrying it, so a revert of the flip fails only the first.

### 15e. The control case — owner-executed, same proof standard as §12

Two halves, matching §12's standard: a real alert reaching the real receiver,
and proof the path does not depend on the host being monitored.

**First, the routing half — needs no live outage.**
Over the tunnel from §11:

```bash
amtool alert add alertname=HostOrServiceDown severity=critical host=ops1 job=node instance=10.20.1.50:9100 expected_up=true --alertmanager.url=http://127.0.0.1:9093
```

Confirm delivery the same way §12.1 does — a real email at
`ALERT_RECIPIENT_EMAIL`, not only that Alertmanager's API reports it
dispatched. It arrives by the same `email` receiver and the same
`mx1.branchleft.co.uk:587` relay every other host's `HostOrServiceDown` uses
(`stack/alertmanager/alertmanager.yml.tmpl`'s default route) — nothing in
that path runs on `ops1`, which is the property this half proves: the page
for `ops1` being down does not depend on `ops1` being up to send it.

**Second, the detection half — a real outage.** Stop the exporter
and watch the real rule fire, rather than an injected alert:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@"$HOST_PRIVATE_IP" 'systemctl stop node_exporter.service'
```

Wait 5 minutes (`HostOrServiceDown`'s `for:`), then repeat 15d's query and
confirm it now returns `0` or empty, and that the same email arrives as the
first half proved reachable. `alert_rules_test.yml`'s promtool case (grep
`host="ops1"`) already proves the rule _would_ fire against this exact label
shape; this step is the live proof the wiring in front of it — the real
exporter, the real scrape, the real Alertmanager route — does too. Bring it
back:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@"$HOST_PRIVATE_IP" 'systemctl start node_exporter.service'
```

Confirm 15d's query returns `1` again.

### 15f. The tenant hosts: db-t1, app-t1 and edge-t (branchLeft/workspace#1810)

The three tenants-project hosts apply the same `node_exporter` role (`ansible/playbooks/dbt1.yml`,
`appt1.yml`, `edget.yml`) and are in `MONITORED_NODE_HOSTS` as `expectedUp: false`, on the tenants
network's addresses (`TENANTS_HOST_IPS`). They page nobody until each is enrolled and flipped, the
same rule as every host above. Three things are true of them that are not true of `ops1`.

**The tenants network is not the estate's network.** A network does not span hcloud projects and the
tenants project reuses the estate's address range, so `10.20.1.200`, `.201` and `.210` mean nothing
to the Prometheus on edge1, which reads them through a restricted SSH tunnel to edge-t instead
(branchLeft/workspace#3922, `ansible/roles/tenant_scrape_tunnel`, `hetzner/monitoring/tenantTunnel.ts`):
its scrape fails, quietly, until that tunnel is applied, and no flip below is made before it is in
place and a query for the host returns `1`. Until then the disk, memory and
host-down alerts are proven by promtool only (`alert_rules_test.yml` and `alert_rules_memory_test.yml`,
grep the host's address): the rules do not select on `host` or `expected_up`, so they evaluate for a
tenant host the moment its series arrive, and `HostOrServiceDown` waits for the flip.

**Stated local log retention, per host.** Each host's journal keeps an entry for at most 30 days and
at most 500M (`host_baseline_journal_retention_days: 30` in the host's playbook), inside the 90 days
the website's privacy notice states for server logs. `db-t1` also bounds each container's log to three
files of 10 MB. `edge-t`'s Caddy log, when its edge stack lands, follows the edge's own 30 days
(`hetzner/edge/render.md`, `logDirective`). The privacy notice is the owner's: if its figure moves
below 30 days, these move with it, and `checks/test_tenant_host_monitoring.py` holds the ceiling.

**No metrics port is public.** Every exporter binds a private or loopback address (node_exporter the
host's tenants-network address, the MySQL exporter `127.0.0.1`), no tenant firewall has a rule for an
exporter's port (`hetzner/tenants.metricsPorts.test.ts`), and `db-t1` and `app-t1` have no public
address at all. The one public host is `edge-t`. After its first apply, from a machine outside the
tenants project, with `EDGE_T_IPV4` read in (`read -r EDGE_T_IPV4`):

```bash
for port in 9100 9104 9105; do nc -zv -w 5 "$EDGE_T_IPV4" "$port"; done
```

Expect each to time out or be refused. Any `succeeded` is a finding: stop and report it.

**Enrolling a host.** Once the host's exporter is installed by the gated apply and a path from edge1
exists, read it back with 15d's query with `host="db-t1"` (or `app-t1`, `edge-t`); expect one series,
value `1`. Then flip that host's `expectedUp` to `true` in `render.ts`, regenerate with `pnpm run
render`, and run 15e's second half against it: stop `node_exporter.service` on the host, wait 5
minutes, and the `HostOrServiceDown` email for that host arrives; start it again and the query reads
`1`.

## 16. The page register

`hetzner/monitoring/pageRegister.ts` is the single committed list of what
may page a phone. Adding an entry is a decision, not a configuration
change, and `renderAlertmanagerTemplate` renders the page route in
`stack/alertmanager/alertmanager.yml.tmpl` from that list and nothing else
-- `pageRegister.test.ts`'s `findUnregisteredPageSeverityAlerts` fails the
build if a rule ever carries `severity: page` under an alertname the
register does not know.

Five entries route through this stack's own Alertmanager, matched on
`severity = "page"` and their `alertname`, and grouped on the `tenant`
label rather than on `alertname` -- two different entries firing for the
same tenant collapse into one notification, because it is one incident, not
two. The sixth -- a stopped drain worker -- pages through its own
Healthchecks.io dead-man's switch directly, so it renders no Alertmanager
route at all; it is listed in the register purely so the register still
names every path that can reach a phone.
A seventh, the abuse report, is posted by the mail host itself straight to
the pager (`deliveryPath: 'ntfy_direct'`) and renders no route either.

**The receiver is `ntfy-page`: a webhook to the self-hosted ntfy in this
stack.** Alertmanager publishes over the stack's own network to
`http://ntfy:80/branchleft-pages`, authenticated with a bearer token, at
ntfy's maximum priority. ntfy denies all access by default; the owner's phone
reads the one topic with its own login, and Alertmanager and the upstream
release watcher can only write to it. The phone subscribes at
`ntfy.branchleft.co.uk` through the edge. `upstream-base-url` is unset on
purpose, so no message is relayed to a third-party server.

The secrets reach the host in a file of their own, `/etc/branchleft/ntfy-pager.env`,
written by the `ntfy_pager` role: four variables (`NTFY_PAGER_TOKEN`, `NTFY_WATCHER_TOKEN`,
`NTFY_OWNER_PASSWORD_HASH`, `NTFY_MACHINE_PASSWORD_HASH`), substituted by
`render_alertmanager_config.py` into `alertmanager.yml` and `ntfy/server.yml`.
**They are optional to the stack, not to the pager.** If any is missing or
malformed the script prints a `WARNING ... ntfy pager is DISABLED` line naming
the variable, writes a locked ntfy config (deny-all, no users) and carries on:
email and the rest of monitoring keep running, and page alerts reach nobody
until the variables are fixed and the unit restarted. The install and phone
steps, with the test page and its read-back, are in the ghost-platform-docs
page `ntfy-pager-install-runbook.md`.

**A report to abuse@ pages the phone through its own grant.** The mail host posts straight to
the pager, not through Alertmanager. The server config gives the `mx1` machine user one
publish-only grant on its own topic, `branchleft-abuse`, which the owner's login can read; the
mail host cannot read it back, cannot write the page topic and has no other access. Its token
is a fifth, optional line of the same file, `NTFY_MX1_TOKEN`, written by the `ntfy_pager` role
from the optional input `ntfy_pager_mx1_token`; with none, or a malformed or reused one, the
renderer drops that one token line, warns by name, and the pager and every other grant go on
unchanged. On the mail host the `mx1_abuse_page` role polls abuse@ and posts one fixed notice
(no sender, no message text, no tenant). The steps that make it live, and what good looks like at
each, are the owner's and are in the pull request that added it.

**Every `severity=critical` alert also pages the phone** (the owner's ruling:
critical alerts only, over self-hosted ntfy). A critical alert goes to
`ntfy-page` and to the off-host email it reached before; the two mail-host
alerts keep their dead-man route as well, and an on-host critical alert pages
the phone but never leaves mx1 by email. Warnings never page.

The critical node and the page node have their own pace: a ten-second group
wait, a one-minute group interval (so a resolved notice and a new alert arrive
within about a minute) and a 30-minute repeat while an alert is still firing.
They do not inherit the root route's one-hour and 24-hour email intervals. The
owned-ban node (`EdgeBanIssued`) keeps main's timings instead, a 30-second group
wait and a five-minute group interval, and inherits the root's 24-hour repeat;
the 30-minute repeat does not apply to it. The values and the reasons are in
`monitoring/pageRegister.md`; `pageRegister.test.ts` reads them from the
rendered route tree, since `amtool` cannot.

The pager's own death is caught by the external probe every public hostname
gets: `BlackboxProbeFailed` for `https://ntfy.branchleft.co.uk` is critical,
so it tries the pager (which is the thing that is down) and also emails the
off-host mailbox. The email is the path that arrives. The owner ruled that
enough: there is deliberately no second route and no failed-delivery alert.

The phone is Android only, with no relay: `upstream-base-url` stays unset, and
`pageRegister.test.ts` fails the build if it is set.

An entry marked `dormant` in the register renders no route at all and so
cannot page; flip the flag in the same change that sets the target. Two are
dormant today: appeal latency, until a target is set, and the stopped demo
reaper (`stopped-demo-reaper`, alertname `StoppedDemoReaper`, not
tenant-scoped), until the reaper that ends a demo at the close of its lease
exists and its silence threshold is set. The reaper's alert rule arrives with
the reaper, in the change that flips its flag; a rule carrying
`severity: page` under that alertname before then fails the build, because a
dormant entry reaches no phone. Nothing here is applied to the host: this
section's change is to the committed register, and the rendered Alertmanager
config is unchanged until the entry is switched on.

## Responding to the AppSec fail-open alert

`AppSecFailingOpen` fires when the edge serves requests without WAF inspection.
Caddy waits one second for the CrowdSec AppSec checker, then lets the request
through (`appsec_timeout 1s`, `appsec_fail_open`; `RUNBOOK-edge.md` section 10b).
Nothing is down for visitors, so it is a warning routed to the owner's mailbox.

**The signal.** `increase(crowdsec_appsec_lapi_requests_failures_total[5m]) > 5`,
held for 10 minutes. The counter is Caddy's, not CrowdSec's: CrowdSec cannot report
its own absence (stopped, its metrics port is gone), and a log-derived counter would
need a log shipper the stack does not have.

**Limits.** Only transport failures count (refused connection, timeout). A checker
answering 401 or 500 also fails open and is not counted; the first request shows
that misconfiguration. An absent series never fires.

**Timing.** The expression stays true for 5 minutes after the last failure, so the
alert fires only for an outage of 5 minutes or more: about 15 minutes after a
stopped checker. A CrowdSec restart or a deploy stays silent.

**Response.** On edge1, `docker ps` shows whether the crowdsec container is running,
and `docker logs --since 15m crowdsec` says why it is not answering. Bringing it back
and reading its log is the owner's action.

## 17. Karma, the incident view

Karma shows every alert Alertmanager holds, with the silences on them, grouped
in one page: what is open, since when, and who has silenced it. It reads
`http://alertmanager:9093` and keeps nothing of its own. It is read-only
(`ALERTMANAGER_READONLY`), so creating or expiring a silence stays in
Alertmanager's own page (`http://127.0.0.1:9093/` over the tunnel in step 8).

Karma has no login. That is why it is published on `127.0.0.1:8084` of `edge1`
and nowhere else: not on the private address Grafana uses, which every host on
the private network can reach, and not in `sites.ts` or the Caddyfile.
`hetzner/monitoring/test_karma_compose.py` fails the build if either changes.

To open it, tunnel to `edge1`'s loopback and browse to the local end:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -L 8084:127.0.0.1:8084 root@"$EDGE1_IPV4" -N &
open http://127.0.0.1:8084/
```

Close the tunnel when done (`kill %1` in the same shell). To check it is not
reachable any other way, run this from the workstation without the tunnel:

```bash
curl -s -m 5 -o /dev/null -w '%{http_code}\n' http://"$EDGE1_IPV4":8084/
```

Expect a connection failure or timeout, never an HTTP response.

An empty page with a red banner naming an Alertmanager means Karma cannot read
`alertmanager:9093`: read `docker logs monitoring-karma-1` on `edge1` for the
error. The container's health probe is `karma --check-config`, which proves the
configuration parses and not that the server answers; the live read is what
CI proves on every change, by posting an alert and reading it back through
Karma (`ci-config-validate.yml`, "Start Karma against Alertmanager").

Karma arrives on the host through the gated Ansible apply that delivers
`compose.yml`; nothing here is a hand step.

## Responding to the mail-delivery alerts

Three rules read Stalwart's own counters from the `stalwart` job. They answer
a question the blackbox probes cannot: `MailHostDown` tells you mx1 stopped
answering, and these tell you it is answering and doing the wrong thing with
the mail it accepts.

**`MailDeliveryVolumeSpike`** -- over 200 delivery attempts in an hour, held
for 15 minutes. This is the fast one, and the one to act on: it is what an
abusive signup flood looks like from the mail host, an hour or more before any
bounce ratio moves. The edge rate limiter is the control that should have
stopped it; this alert firing means the control did not. Check Caddy's
`caddy_rate_limit_declined_requests_total` for the same window --
`RateLimitDeclinesSustained` reads the same counter, but only fires after 30
minutes of continuous declines, so its silence says nothing about a short
burst -- and confirm the traffic is actually transiting the edge before
concluding the limiter failed.
The threshold is a ceiling picked from "this estate has no reason to send at
this rate", not from observed volume; re-tune it once a fortnight of real data
exists.

**`MailDeliveryFailureRatioHigh`** -- over 10% of delivery attempts in six
hours failed permanently, on at least 20 attempts. This is a sender-reputation
signal and it is slow by construction: a ratio only moves once receiving
providers start rejecting. Read it as "something we sent is being refused",
not as an outage. The usual causes, in the order worth checking: a DNS record
(SPF, DKIM, DMARC) that changed or expired; a list of addresses that were
never real, which is what a signup flood leaves behind; and a blocklist
listing, which shows up as rejections concentrated on one provider.

This is the **closest available proxy** for sender reputation, not a measure
of it. Complaint rate -- the number an ESP would quote -- is reported by
receiving providers through out-of-band feedback loops, and no self-hosted MTA
can observe it. The real complaint rate for Outlook.com/Hotmail recipients is
Microsoft's own Smart Network Data Services (SNDS) feed, covered below. Gmail's
equivalent, Google Postmaster Tools, is a separate, deliberately deferred story.

**`MailDeliveryMetricsMissing`** -- the scrape succeeds and publishes no
`delivery_completed` at all. It does not by itself mean mail is broken: after a
Stalwart restart with no delivery since, the counter is absent until the next
delivery, so this can mean no mail has been delivered. Either way the two rules
above have lost their input and have been silently unable to fire. Treat it as a
broken monitor, not a mail incident: check whether Stalwart was upgraded or
its metrics level reconfigured, then correct the metric names in
`monitoring/render.ts` and re-run the deploy. The rules are covered by
`monitoring/alert_rules_test.yml`, so a name change should be made there
first and watched to fail.

**`MailDeliveryFailuresPersist`** -- three or more permanent delivery failures
(`delivery_dsn_perm_fail`) in six hours. One bounce never fires it: a single
bounce is one message, and the floor of three is what makes it a pattern. Check
which messages are bouncing before assuming a recipient-list problem.

**`MailDeliveriesStopped`** -- mx1 completed no delivery in 24 hours
(`delivery_completed` flat) while its scrape is up. A quiet night does not fire
it, because the 24-hour window still holds the day's deliveries. A genuinely
quiet day would fire it, and nothing on main tells that apart from a stop yet.
Its limits: the counter also counts local deliveries, so inbound mail moving it
does not show that mail leaves the server (outbound deferral is
`MailDeliveryDeferred`'s job); one completed delivery clears it, so it can fire
again a day later; and after a restart with no delivery since, the counter is
absent and this rule stays silent (`MailDeliveryMetricsMissing` fires instead).
Check the queue on mx1 and whether Stalwart accepts mail.

**`MailDeliveryDeferred`** -- a remote server deferred mx1 more than 5 times
in six hours (`queue_rescheduled`), against a baseline of 0-2 a day.
**`MailDelayNotified`** -- mx1 sent a sender a delay notice
(`delivery_dsn_temp_fail`), which means someone is already waiting: a reader
on a sign-in link, or an alert that has not arrived. Stalwart's counters carry
no recipient-domain label, so neither can name the provider; Gmail's
`421 4.7.28` against a cold IP is the likeliest. What to do:

1. **Never resend** anything into it. The queue's backoff is the correct
   pacing; resends are the "unusual rate" Gmail objects to.
2. Check Google Postmaster Tools (branchleft.co.uk) for IP and domain
   reputation and delivery errors over the same days.
3. Which messages are stuck, and to which domain, is visible only on mx1 --
   an owner step, since mx1 is never agent-operated.

### Alerts that stay on mx1 (`notify: on-host`)

Alertmanager's `email` receiver sends to an off-host mailbox, and every
message it sends is an external delivery from mx1's IP. Rules labelled
`notify: on-host` route instead to `email-on-host`, a mailbox on mx1 that
mx1 delivers locally, so they cost no sending reputation. Two kinds carry it:

- **The SNDS rules.** They are expected to fire while mx1's volume is too
  low for Microsoft to report, and unengaged repeats of machine mail to an
  external provider spend the very reputation they watch. The exception is
  `SNDSAccessLinkExpiringSoon`, which also carries `owner_action` (below) and
  so reaches the off-host mailbox too.
- **The two deferral rules above.** The provider deferring mx1 is usually
  the one hosting the off-host mailbox, so the alert would queue behind the
  mail it reports on.

**The `owner_action` label.** An alert whose fix needs the owner's own hands
carries `owner_action: "true"`: a portal visit, a spend, a dated expiry, or a
value only the owner can set. The `owner_action` route in
`alertmanager.yml.tmpl` (lines 42-46) sends such a warning to the off-host `email` receiver as well as to
`email-on-host`, so the owner reads it off-host. Criticals are not
duplicated: they already reach the off-host mailbox. Seven alerts carry the
label, in `hetzner/monitoring/stack/prometheus/alerts.yml` (rendered from
`hetzner/monitoring/render.ts`):

- `HostMemoryPressure` and `HostDiskSpaceLow`: the scale-out triggers in the
  capacity doc (provision a host, grow a volume), which the owner funds.
- `MySQLConnectionsHigh`: the database scale-out trigger, which needs the
  owner's decision on the next database rung.
- `TLSCertificateExpiringSoon` and `MailCertificateExpiringSoon`: a certificate
  renewal has failed and needs fixing by hand before hard expiry.
- `NtfyPagerDisabled`: the pager's `NTFY_` values are missing from
  `/etc/branchleft/ntfy-pager.env`, and only the owner sets them.
- `SNDSAccessLinkExpiringSoon`: Microsoft's 30-day SNDS access link has a
  dated expiry, renewed in the SNDS portal.

The routing step in `.github/workflows/ci.yml` tests four of the seven
(`HostMemoryPressure`, `HostDiskSpaceLow`, `MySQLConnectionsHigh` and
`SNDSAccessLinkExpiringSoon`).

**Every `severity: warning` alert also routes to `email-on-host`.** The
off-host mailbox receives critical alerts, and the warnings that carry
`owner_action`, with no resolved notices,
`group_interval: 1h` and `repeat_interval: 24h` (the phone routes are the
exception: see above), because repeated unread
machine mail to Gmail is what spent mx1's reputation. Three `inhibit_rules`
mute an alert whose cause is already firing (`ServiceFlapping` under
`HostOrServiceDown`, `MySQLConnectionsHigh` under `MySQLUnreachable`, the
three mail-delivery rules under `MailHostDown`). The route tree is proven by
CI's `Test the Alertmanager routing` step; amtool cannot test inhibition, so
read it back from `/api/v2/status` on the host after a deploy.

Read the warnings in the on-host mailbox; the `owner_action` ones are read in
both. CI's
`Test the Alertmanager routing` step proves the route tree delivers each to
exactly the receiver it names; `MailHostDown` keeps its off-host path, since
it fires precisely when mx1 cannot deliver anything.

## Responding to the SNDS complaint-rate alerts

Unlike every alert above, these three read a value Microsoft computed, not a
counter this platform emits -- and Microsoft refreshes it at most once a day.
Treat every timestamp on these as "as of Microsoft's last publish", not "as
of now".

**`SNDSComplaintRateHigh`** -- over 0.1% of mail from an IP was marked as
junk by an Outlook.com/Hotmail recipient, on at least 50 messages. This is
the signal `MailDeliveryFailureRatioHigh` structurally cannot be: a message
that is accepted, delivered, and then marked as junk by its recipient never
touches any of Stalwart's own delivery counters, which is exactly the shape
of a magic-link signup flood landing on real, harvested addresses. Check the volume alerts
(`MailDeliveryVolumeSpike`, `RateLimitDeclinesSustained`) for the same
period first -- a real complaint spike from a flood usually arrives a day
after the volume spike that caused it, not alongside it.

**`SNDSReputationRed`** -- Microsoft's own filter-result classification for
an IP is red: most or all mail from it is being routed straight to Junk,
independent of whatever numeric complaint rate is also on record. Read this
one first if both fire together -- a red status is Microsoft's own summary
judgement, and the complaint-rate figure is one input to it among others
this platform cannot see (spam-trap hits, volume trends, complaint history).

**`SNDSAccessLinkExpiringSoon`** -- a chore, not an incident, and the only
one of these that arrives _before_ anything breaks. The automated-access URL
is 25 days old and Microsoft kills it at 30. Rotate it per §14 (disable and
re-enable automated access in the portal, then run §14's command, which puts
the new URL into `/etc/branchleft/host-inputs.json`; the next gated apply
delivers it); the collector restarts its own clock when it sees the new URL and
the alert clears on the next scrape. Left alone, it becomes
`SNDSCollectorFailing` in five days.

**`SNDSCollectorFailing`** -- the collector ran and failed, read straight off
`snds_collector_last_run_success`. `journalctl -u snds-collector.service -n
20` names the cause on the last line. The one that matters:

- `HTTP 400 -- SNDS rejected the automated-access link as malformed`. A
  truncated paste at the hidden prompt is the usual cause; re-run §14's
  command (it prints the byte length to check against the URL's real length),
  and the next gated apply delivers the corrected URL.

**A 404 is deliberately NOT a failure and never reaches this alert.** See
"When SNDS has no data at all" below.

If the link is current and the run still fails, check whether Microsoft has
changed the response format -- `snds/collect_snds_metrics.py`'s
`parse_snds_response` is deliberately defensive (skips a malformed line
rather than raising) but a wholesale schema change still yields zero parsed
records, which reads as "no reputation data available", not as a fault of
its own; watch the run's own stderr for skipped-line warnings.

**`SNDSCollectorStale`** -- the backstop, not the first signal: the collector
has published no fresh snapshot in 36 hours, or has never once succeeded.
Reaching this _without_ `SNDSCollectorFailing` having fired first means the
collector is not running at all rather than running and failing -- check the
timer (`systemctl status snds-collector.timer`), the host, and that
`/var/lib/branchleft/snds-exporter` is still mounted into node-exporter. If
`SNDSCollectorFailing` did fire first, work that one instead; this is the
same incident seen 35 hours later.

## When SNDS has no data at all

**Verified live on 2026-09-17, and the reason the collector treats a 404 as a
normal outcome rather than a fault.** SNDS publishes nothing for an IP that
sent fewer than roughly a hundred messages on a given day. With one
registered IP (`167.233.252.240`, mx1) and near-zero outbound mail, the
portal reported _"No reports found for the selected date"_ for every date in
the preceding month, and every automated-access URL -- the data report, the
IP status report, and the data report for each of seven explicit past dates
-- answered `HTTP 404` with a zero-byte body.

So on this estate, **an empty feed is the steady state, not an incident**. A
collector that treated 404 as a failed run would page hourly, for ever, about
a feed that is merely empty -- which is what it did before this was measured.

What the collector does instead:

- A 404 is a **successful run with no data**. It advances
  `snds_collector_last_success_timestamp_seconds` (so `SNDSCollectorStale`
  stays quiet, correctly) and publishes `snds_data_available 0`.
- `snds_data_available` is the honest signal: `0` means "SNDS has nothing to
  say about us", never "our reputation is clean". Nothing pages on it,
  because nothing is wrong -- but anything reading it will not claim
  reputation is being watched when no reputation data has ever arrived.
- The ambiguity Microsoft leaves in that 404 -- no data, versus an expired or
  invalid link -- is resolved by the link's **age**, which Microsoft does not
  give us and this collector observes for itself.
  `SNDSAccessLinkExpiringSoon` fires at 25 days, five days before an expiry
  could start masquerading as quiet.

**What this means for the reputation alerts.** `SNDSComplaintRateHigh` and
`SNDSReputationRed` cannot fire while `snds_data_available` is `0`, because
there are no series for them to match. That is correct and unavoidable:
there is no reputation data to alert on. Microsoft sender reputation is
effectively unmonitored until outbound volume crosses SNDS's reporting
threshold, and no amount of configuration here changes that. The first day
real data arrives, the collector either parses it or fails loudly on an
unrecognised shape -- it will not quietly publish an empty snapshot that
reads as clean.

**Why the reputation numbers still look fine while these fire.** The two
rules above go quiet rather than critical, because a failed run deliberately
leaves the last good `snds_complaint_rate`/`snds_reputation_status` in place
-- blanking them would read as "no complaints", which is worse. So a green
reputation panel during any of these three means "last known good", not
"currently clean". That is exactly the two-week silence
the earlier SNDS failure was filed for, and `snds_collector_last_run_success`
is the gauge that now contradicts the panel within the hour.

## What this stack deliberately does not do

- **It does not run on its own host.** Doc 14 §3.1's `mon1` split is gated on
  TENANT_1, not on this story; everything here is sized on the assumption
  that it shares `edge1`'s 4 GB with the edge stack.
- **It does not alert on a host whose node exporter is not provisioned.** Such
  a host carries `expected_up: "false"` in `render.ts` -- see that file's
  `MONITORED_NODE_HOSTS` docstring. None does today: `app1` flipped to `true`
  with the `node_exporter` role joining its playbook.
- **It does not send application-level alerts** (contact-form failures,
  per-tenant p95 latency, shim queue drain time). Doc 14 §9.2 and §4 name
  these as later, separately-scoped additions; this story covers the host
  and platform-component layer only.
- **It does not collect Google Postmaster Tools data.** Gmail's equivalent of
  SNDS needs per-domain OAuth against a separate Google API, approved in
  principle but deliberately deferred until a second tenant domain or
  load-bearing Gmail volume makes it worth building.
- **It does not automate SNDS credential renewal.** Neither credential
  Microsoft offers can be renewed unattended: the OAuth bearer token issues
  no `refresh_token` (and lives ~8h, which is why it is not used here), and a
  new automated-access URL is minted only by toggling the feature in the
  portal by hand. §14's 30-day rotation is the only mechanism that exists
  today. What this stack does do is make a lapsed one _loud_:
  `SNDSAccessLinkExpiringSoon` fires five days before the link dies,
  `SNDSCollectorFailing` within the hour if one lapses anyway, and
  `SNDSCollectorNotRunning`/`SNDSCollectorStale` behind both. Note the
  ordering deliberately does not rest on `SNDSCollectorStale` alone -- that
  alert is 36 hours wide, and a reputation feed that has quietly stopped
  refreshing reads exactly like a clean one for the whole of that window.
- **It does not rely on `--cgroup-parent`/`Delegate=yes` to nest containers
  under either systemd unit.** That would make the unit-level `MemoryMax`
  genuinely bound the containers, but it depends on the host's configured
  cgroup driver (systemd vs. cgroupfs) in a way this repository cannot see
  or test without SSH access to a live host, and a wrong `cgroup_parent`
  value fails container _creation_ -- a materially worse outcome than the
  gap it would close. `mem_limit`/`cpu_shares` per container is the
  guaranteed-correct alternative and is what this stack actually ships.
- **It does not pass `--web.enable-lifecycle` to Prometheus.** That flag
  would let a rules-only change reload via `POST /-/reload` instead of a
  restart. Priced and rejected for now: the endpoint takes no
  authentication, and although the published port is loopback-only, every
  other container in this Compose project -- `alertmanager`, `grafana`,
  `node-exporter`, `blackbox-exporter`, `cadvisor` -- can already reach
  `http://prometheus:9090/-/reload` by service name on the stack's own
  default network, so the real trust boundary is "any container in this
  stack", not "SSH access to the host". It would also only ever help
  Prometheus: Alertmanager's config still needs
  `render_alertmanager_config.py` to rerun, and only `ExecStartPre` triggers
  that, so this would add a second, narrower update path alongside the
  restart this runbook already documents rather than replacing it. Revisit
  as a change to the running stack, in its own right, only if the restart's
  cost -- a few seconds with no scraping; the TSDB itself persists across
  it -- becomes a real problem.
