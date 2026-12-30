# Runbook — enable Stalwart's Prometheus exporter on mx1

Enables Stalwart's authenticated Prometheus exporter on `mx1`, for `edge1`'s Prometheus to scrape.

The `mx1_stack` role (`ansible/roles/mx1_stack`, applied to mx1 by `ansible/playbooks/mx1.yml`) creates the
`STALWART_PROMETHEUS_SECRET` line in `/opt/stalwart/.env` on its own first apply and never prints
or rotates it; the Prometheus scrape-side steps below stay owner steps and are not part of the role.

## What is wrong

Ghost's members magic-link endpoint is an unauthenticated trigger that makes the
platform send email. The edge now throttles it on a hostname-routed path,
but doc 12 §1 is explicit that a flood which stays under the rate limit, or
arrives from rotating sources, moves **reputation** rather than request rate.
Reputation is bounce and rejection behaviour, and without the exporter none of
it reaches the monitoring stack: the four blackbox liveness probes stay green
through a deliverability collapse.

Stalwart does export the counters — `delivery.double-bounce`,
`delivery.dsn-perm-fail`, `delivery.rcpt-to-rejected`, `queue.count` and the
rest — on a Prometheus endpoint that is simply switched off.

## Blast radius

- **Changes:** Stalwart's `Metrics` singleton (exporter on, with credentials),
  and its `Http` endpoint policy, which gains two allow rules ahead of the
  existing blanket 421.
- **Restarts `stalwart` twice** — once by `docker compose up -d` picking up the
  new environment variable, once by the reconciler applying settings. **Mail is
  down for the duration of each restart**, seconds rather than minutes. Inbound
  senders retry; this is not a silent loss, but do not run it during a send.
- **Does not change:** listeners, ports, ACME, DKIM, mailboxes, the firewall,
  the shim. No Pulumi runs. `mail/firewall.ts` already opens 443 and is
  untouched.
- **Widens what 443 serves**, from nothing-but-ACME to one additional path.
  That path is pinned to `edge1`'s two addresses _and_ requires basic auth;
  neither alone is the control.
- **Reversible.** See "Rollback".

## Before you start

1. `~/.ssh/id_ed25519_hetzner` present. Every `ssh`/`rsync` below needs `-i`
   with it.

Nothing to generate or paste. The `mx1_stack` role mints the secret on mx1
(Step 2), and Steps 5 and V3 copy it from mx1 without printing it. Its
alphabet is letters and digits only, deliberately: the value goes into a
shell-sourced `.env` on `mx1` and a `KEY=value` env file on `edge1`, where a
`$` or a quote would be a silent truncation rather than an error.

Throughout: **never paste the secret into an issue, a PR, a commit or a chat
message.** It reaches its two files by the commands below and nowhere else.

---

## Step 1 — stage the updated provisioning scripts on mx1

```bash
read -r "MX1_IPV4?mx1 public IPv4 (hcloud server describe mx1, branchleft-mail project token): " && export MX1_IPV4
cd ~/branchLeft/shared-infra && git checkout main && git pull --ff-only
rsync -av -e "ssh -i ~/.ssh/id_ed25519_hetzner" \
  mail/provision/ root@"$MX1_IPV4":/root/mail-provision/
```

Expect a file list including `configure_stalwart.py` and `docker-compose.yml`,
and a `sent … bytes` summary. Staging only — nothing has changed on the running
server yet.

## Step 2 — the secret file is made by the `mx1_stack` role

Covered by the role, not by hand. Its first apply mints `/opt/stalwart/.env` with
`STALWART_PROMETHEUS_SECRET` (mode `0600`, generated on the host, never printed or
rotated), and it never overwrites an existing file. See
`ansible/roles/mx1_stack/README.md`, "Stalwart's project". Nothing is pasted at a
prompt.

Check the file exists, and note its byte count (names only, never the value):

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'test -f /opt/stalwart/.env && stat -c "%s bytes, mode %a" /opt/stalwart/.env || echo ABSENT'
```

Step 5 copies the value from this file to edge1. Nothing in this runbook asks you
to read it.

## Step 3 — the role recreates the container so it carries the variable

Covered by the role's Stalwart class run (`mx1_stack`, stamp
`mx1_stack_stalwart_stamp`), which brings the project up when its inputs change,
including the environment file. Its README is the reference.

Confirm the variable actually reached the process:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'docker inspect stalwart --format "{{range .Config.Env}}{{println .}}{{end}}" | cut -d= -f1 | grep STALWART'
```

Expect `STALWART_HOSTNAME` and `STALWART_PROMETHEUS_SECRET`. **Names only** —
`cut` drops the values deliberately.

## Step 4 — apply the settings

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'bash /root/mail-provision/40-configure-stalwart.sh'
```

Expect, among the other reconcilers' no-ops:

```
configure_stalwart: enabled the authenticated Prometheus metrics exporter
configure_stalwart: set the HTTP access-control rule (webadmin off 443, metrics path open to edge1 only)
configure_stalwart: restarted stalwart to apply changes
```

A second run of this script must print `no-op` for both lines. If it does not,
the reconciler is fighting the live state — stop and report rather than
re-running.

---

## Verify

Three checks. **All three are required**: the first two each pass identically
under failures the third one catches.

**V1 — the endpoint answers `edge1`, authenticated.** Run from `edge1`,
reading the credential from the file rather than the command line.

**`-4` is required, not tidiness.** `mx1` publishes an AAAA record, so curl
prefers IPv6 unless told otherwise, and only `edge1`'s IPv4 address is allowed
through the endpoint policy — see `METRICS_SCRAPE_SOURCES` for why v6 is not
listed. Without `-4` this returns `421` on a correctly configured server.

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
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'S=$(sed -n "s/^STALWART_PROMETHEUS_SECRET=//p" /etc/branchleft/monitoring.env); \
   curl -4 -sS -o /tmp/m.txt -w "%{http_code}\n" -u "prometheus:$S" \
     https://mx1.branchleft.co.uk/metrics/prometheus; \
   grep -vc "^#" /tmp/m.txt; rm -f /tmp/m.txt'
```

Expect `200`, then a series count **greater than 0**. A `200` with a count of
`0` means the exporter is on but exporting nothing — report the metric names
actually present rather than assuming.

**Also run it without the credential**, which must return `401`:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
  'curl -4 -sS -o /dev/null -w "%{http_code}\n" https://mx1.branchleft.co.uk/metrics/prometheus'
```

`401` proves authentication is enforced rather than merely configured. A `200`
here means the endpoint is open and the credential is decorative.

This step needs **Step 5** below to have run first.

**V2 — the webadmin is still refused on 443.** From your Mac:

```bash
curl -sk -o /dev/null -w "%{http_code}\n" https://mx1.branchleft.co.uk/
```

Expect `421`.

Anything else means the endpoint policy is not what this repo says it is —
`x:Http/set` applied something other than `HTTP_ENDPOINT_POLICY`, or an
operator has since edited the rule in the admin UI. It is **not** an ordering
mistake: the allow rules match one exact path, so no ordering of them can let
`/` through. Read the live rule before doing anything else. `$MX1_IPV4` is
set under Step 1 above; re-set it first if you are entering this section
independently:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'curl -sS -u "$(cut -d: -f1 /root/.stalwart-admin-credentials):$(cut -d: -f2 /root/.stalwart-admin-credentials)" \
     -H "Content-Type: application/json" \
     -d "{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"x:Http/get\",{\"ids\":[\"singleton\"]},\"0\"]]}" \
     http://127.0.0.1:8080/jmap'
```

**Treat a non-421 as an incident** — the admin interface is reachable on a
public listener — and roll back before diagnosing further.

**V3 — the metrics path is refused from anywhere that is not `edge1`.** From
your Mac, with the real credential:

```bash
PROMETHEUS_METRICS_SECRET=$(ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'sed -n "s/^STALWART_PROMETHEUS_SECRET=//p" /opt/stalwart/.env') && export PROMETHEUS_METRICS_SECRET
 curl -4 -sk -o /dev/null -w "%{http_code}\n" \
  -u "prometheus:$PROMETHEUS_METRICS_SECRET" https://mx1.branchleft.co.uk/metrics/prometheus
```

**Use `-4`.** Over IPv6 this returns `421` whatever the pin does, since no v6
source is allowed — so a v6 run passes for the wrong reason and proves nothing
about the pin. `-4` puts the request on the one family the allow rule can
actually match, which is what makes the refusal mean something.

Expect `421`. **A `200` here is the finding that matters**: it means the source
pin is inert and the endpoint is internet-reachable behind one password. V1 and
V2 both pass in that state, which is why this check exists.

(This is the one command that puts the secret on a command line: the shell
expands `$PROMETHEUS_METRICS_SECRET` into it, so it is visible in the process
list while curl runs. It is on your own machine, and it is worth it: nothing
else distinguishes "pinned to edge1" from "open to the world with a password".
Afterwards run `unset PROMETHEUS_METRICS_SECRET`.)

## Step 5 — write the credential on edge1

V1 depends on this, so run it before V1 — before "Verify" has derived
`$EDGE1_IPV4` for its own use, so this step derives its own copy rather than
pointing back at a section that has not run yet. It copies the line from mx1 rather than prompting for it:

```bash
EDGE1_IPV4=$(hcloud server ip edge1)
ssh -i ~/.ssh/id_ed25519_hetzner root@"$MX1_IPV4" \
  'grep "^STALWART_PROMETHEUS_SECRET=" /opt/stalwart/.env' \
  | ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" \
    'cat >> /etc/branchleft/monitoring.env; grep -c "^STALWART_PROMETHEUS_SECRET=" /etc/branchleft/monitoring.env'
```

The line travels from mx1's `.env` through this machine's pipe to edge1's file. It
is never printed and never written to disk on your Mac.

Expect `1`. **A `2` means the line was appended twice** — the last one wins for
most parsers, but two copies drift the moment one is rotated. Remove the
duplicate before continuing.

Note this **appends** to an existing file that already holds other credentials
and a personal email address. Do not rewrite the file.

## Rollback

**A plain `git revert` does not undo this, and that is the trap worth stating
first.** Stalwart's settings live in its database, not in a file this repo
owns. Reverting deletes `_reconcile_metrics` from the script — so nothing is
left that would ever turn the exporter _off_, and it stays `Enabled` on the
running server indefinitely. The revert closes the endpoint policy but leaves
the exporter running behind it.

To actually roll back, **disable through the reconciler first, then revert**:

1. On your Mac, in a checkout of the merge commit (not a revert of it), set
   `METRICS_TARGET["prometheus"]` to `{"@type": "Disabled"}` and delete
   `METRICS_PATH` from `METRICS_SCRAPE_SOURCES`' allow rules by setting
   `METRICS_SCRAPE_SOURCES = ()`.
2. Re-run steps 1 and 4 of this runbook. Expect `enabled the authenticated
Prometheus metrics exporter` to be replaced by an update, and the
   access-control line to reapply with the blanket 421 alone.
3. Verify with V2 (`421` for `/`) and V3 (`421` for the metrics path, now
   because it is disabled rather than pinned).
4. Only then `git revert` the merge commit, so the repo and the server agree.

`/opt/stalwart/.env` can be left in place — `30-deploy-stalwart.sh` never
overwrites an existing one, and a secret for a disabled exporter is inert.

There is no faster lever. Stalwart has no config file to edit and no CLI flag
for this; the API is the only interface, and the reconciler is how this
platform drives it.

## What this deliberately does not do

- **No alert rules.** Alert rules for Stalwart's own metrics are in the
  `mail-delivery` group of `hetzner/monitoring/stack/prometheus/alerts.yml`, and
  the certificate mx1 presents is covered by `MailCertificateExpiringSoon` on the
  `blackbox_mail` job, which warns 14 days before it expires (the series comes
  from ports 465 and 993 only).
- **No complaint-rate signal.** Feedback loops are reported out of band by
  receiving providers; no self-hosted MTA produces them. The honest substitute
  is a rejection/DSN **ratio**.
- **No firewall change.** 443 was already open.
