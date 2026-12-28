# Comments moved from `render.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const GENERATED_BANNER = [`)

```text
Renders the monitoring stack's Prometheus scrape configuration and alert
rules from the estate address plan and the hostname registry in `sites.ts`.
Pure string building, kept in step with the committed output by
`render.test.ts`. See render.md#module-overview for the rest.
```

## Block 2 (above `export interface MonitoredHost {`)

```text
The estate hosts this stack watches, and whether each node_exporter target
is expected to answer today -- the first four are, so those node targets
contribute to `HostOrServiceDown` below; the tenant hosts that follow are
not yet. A host's membership and `expectedUp` flip are
reviewed, never hand-edited; see
render.md#monitoredhost--monitored_node_hosts for why, and why the
membership below is reviewed rather than derived from `HOST_IPS` whole.
```

## Block 3 (above `export const DEMO1_PUBLIC_IPV4 = '2.28.114.186';`)

```text
demo1, the demo host, is in the separate `demos` Hetzner project: a private
network does not span projects, so its exporter is scraped over its public
address. The address is a literal, as `MX1_PUBLIC_IPV4` is: this renderer is
pure string building, committed and compared, so it has no stack reference
to read an output through (the Pulumi programs read `edge1PublicIpv4` that
way). It is the `demo1PublicIpv4` output of `ghost-platform/infra/demo-host`,
a primary IP declared with `autoDelete: false` and delete protection so it
outlives a rebuild of the server, and `render.test.ts` holds it equal to the
address demo1 already has in `ansible/owner_vars/edge1.yml`
(`ci_jump_destinations`). Prometheus runs on edge1, so the scrape leaves from
edge1's public address, the one source demo1's firewall admits on 9100. The
control is the exporter's client-certificate check, not the address: see
render.md#demo1s-node-target.
```

## Block 4 (above `/**`)

```text
`mx1` is watched two ways, deliberately: liveness from outside (a
protocol-aware blackbox probe, never a bare TCP connect) and delivery
outcomes from inside (Stalwart's own exporter). See render.md#mx1s-two-watch-paths.
```

## Block 5 (above `export const MONITORED_MYSQLD_HOST: MonitoredHost = {`)

```text
`db1`'s MySQL exporter is live, so unlike the `node` targets above this
one is expected to answer and pages when it does not -- the flip from
`false` is a hand edit satisfied by a deploy in another repo, which once
hid a four-day crash loop; see render.md#monitored_mysqld_host.
```

## Block 6 (above `export const MONITORED_REPLICA_HOST: MonitoredHost = {`)

```text
The replica host's MySQL exporter, read on db1's private address through
the tunnel's metrics forward (`../provision/branchleft-db-tunnel.service`).
See render.md#monitored_replica_host for the flip and the teardown.
```

## Block 7 (above `export const REPLICA_TUNNEL_DEADLINE = '2026-11-01T00:00:00Z';`)

```text
The instant after which the tunnel is no longer accepted: UTC, second
precision, `YYYY-MM-DDTHH:MM:SSZ`. Set in the same reviewed change that
flips `MONITORED_REPLICA_HOST.expectedUp`; see
render.md#replica_tunnel_deadline. Rendering refuses anything else.
```

## Block 8 (above `export const REPORTING_CLOCK_ALARM_SECONDS = 72000;`)

```text
Seconds after a tier-two match's reporting clock starts before the page
fires: 20 hours, leaving 4 hours of the 24-hour window to act. Set here
rather than inline so a change is one reviewed line.
```

## Block 9 (above `const EDGE_BAN_CLASSIFIER_LAST_RUN = 'edge_ban_owner_last_run_timesta...`)

```text
The classifier's two ways of going quiet: a last-run time more than 900
seconds old (three timer periods), or no such series at all. `max` drops
the series' own labels so both branches are the same unlabelled alert and a
series appearing or vanishing does not restart `for`. The stale alert
reads the series as absent at once (its `for` is the hold); the
page-everything fallback reads it as absent only when no sample has been
seen for ten minutes, so one lost scrape does not page every ban.
```

## Block 10 (above `export const EDGE_BAN_OWNER_ENABLED = false;`)

```text
Whether the edge_ban_owner role is installed on edge1: it must equal
`edge_ban_owner_enabled` in `ansible/roles/edge_ban_owner/defaults/main.yml`,
and `render.test.ts` fails when they differ. While false there is no
classifier, so `EdgeBanOwnerStale` would fire for ever and the Alertmanager
template discards it instead of paging; every ban still pages through the
fallback. The rules are the same either way. Flip both in one commit and
run `pnpm run render`.
```

## Block 11 (above `const DB_BACKUP_HOST = 'db1';`)

```text
db1's own backup freshness rules select on the `host` label its node
target carries (`nodeTarget` renders it from `MONITORED_NODE_HOSTS`), so a
series that merely shares a metric name never satisfies them.
```

## Block 12 (above `const OPS1_SERIES = 'host="ops1"';`)

```text
The control-plane backup (ansible/roles/control_plane_backup) runs nightly at 02:40 UTC with up to 5m of
random delay, and its unit is stopped at 2h, so two healthy successes are at most 26h05m apart. 36h
(1.5 x the cadence, as for TenantBackupAgeHigh) leaves 9h55m of margin. Backup copy 1 expires an object
10 days after it is put, so a night missed at 36h still leaves about 8.5 days to put a copy back.
```

## Block 13 (above `export const BINLOG_PULL_STALE_SECONDS = 3600;`)

```text
The tenant database host's binary-log pull (ansible/roles/binlog_pull) runs on ops1 every 15m and its
unit is stopped at 10m, so a healthy gap between two clean runs is under 25m. 1h is three runs in a
row failed or missed. A gap or an unshipped log is held for 30m, two runs: the next pull ships a log
that failed once, so one failed run is not a gap yet.
```

## Block 14 (above `const SCANNER_SELECTOR = 'job="node", expected_up="true"';`)

```text
The scanner series reach Prometheus through a host's node_exporter textfile
collector, so they carry that node target's labels. `expected_up="true"`
is what keeps every scanner rule silent for a host (today `app1`) whose
exporter has not been confirmed live; see render.md#the-scanner-rule-group.
```

## Block 15 (above `const STORAGE_GATEWAY_HOST = 'micros1';`)

```text
The storage gateway's series reach Prometheus through its host's node_exporter textfile
collector (the role's probe writes them), so they carry that node target's labels. The host's
name is the one in `ansible/checks/host_roles/`, and `expected_up="true"` keeps every rule
silent until the host is in `MONITORED_NODE_HOSTS` and confirmed live; see
render.md#the-storage-gateway-rule-group. The spool is on the host's root filesystem: it has no volume.
```

## Block 16 (above `export const CADDY_METRICS_PORT = 9091;`)

```text
Caddy's and CrowdSec's own metrics listeners, enabled by a scoped edit in
`../edge/render.ts` and `../edge/stack/compose.yml` respectively (see those
files). Both bind to `edge1`'s private address, published there by Compose
rather than to `0.0.0.0`, so nothing off the private network can reach
them -- this Prometheus container reaches them the same way any other
process on this host reaches a service bound to the host's own private
interface.
```

## Block 17 (above `export const WEBSITE_METRICS_PORT = 9092;`)

```text
The website's contact-form send-failure counter (doc 14 §9.2), served by
its own Compose service in `branchLeft/website`'s `deploy/compose.yml`,
bound to `app1`'s private address the same way Caddy's and CrowdSec's
metrics ports above are bound to `edge1`'s -- never through Caddy, never on
the public interface.
```

## Block 18 (above `export const OBJECT_STORAGE_ENDPOINT_HOST = 'hel1.your-objectstorage....`)

```text
The public bucket endpoint of the region the estate's Object Storage lives
in (the Pulumi state bucket is on it). The probe needs no credential. The
module of the same name is hand-written in stack/blackbox/blackbox.yml.
```

## Block 19 (above `const MX1_HOSTNAME = 'mx1.branchleft.co.uk';`)

```text
mx1 has no entry in the estate address plan -- it is not on this host's
private network, so there is no fixed private address to look one up by
-- so its DNS name is the address a probe uses, the same way blackbox_http
below reaches every sites.ts hostname by name rather than by IP.
```

## Block 20 (above `export const MX1_SHIM_TLS_PORT = 8443;`)

```text
The mailgun shim's Caddy TLS listener on mx1 (bulk mail from the sending
application and the collector drain). It is open to the whole internet
(`mail/firewall.ts`), so a probe from edge1 reaches it like any client.
Probed with `tls_connect` alongside 465 and 993: a completed handshake with
a verified certificate, not a plain TCP connect.
```

## Block 21 (above `const MX1_PUBLIC_IPV4 = '167.233.252.240';`)

```text
The Stalwart exporter is reached by **address, not by name**: mx1's IPv6
(AAAA) half is not admitted by Stalwart's access-control rule, and naming
the address removes a Go dialer's own family choice rather than relying
on resolver preference. See render.md#mx1_public_ipv4.
```

## Block 22 (above `export const STALWART_METRICS_PORT = 443;`)

```text
Basic auth over TLS, password read from a file never committed --
`stack/render_alertmanager_config.py` writes it on the host before every
start, same as `alertmanager.yml`. A missing file just means
`up{job="stalwart"} == 0`, never a Prometheus start failure. See
render.md#stalwart_metrics_port.
```

## Block 23 (above `export const RELEASE_WATCHER_HOST = 'raw.githubusercontent.com';`)

```text
The release watcher's poll-age gauge. The watcher is a scheduled GitHub
Actions run in branchLeft/ghost-platform (no host of ours runs it), and it
commits `release-watcher.prom` to that repository's `state/release-watcher`
branch. The repository is public, so Prometheus scrapes the file straight
from the raw-content host: nothing is pushed, no token is held, and a
watcher that stops running leaves the file's timestamp where it was. See
render.md#the-release-watcher-scrape-path.
```

## Block 24 (above `function mailProbeStaticConfig(ports: readonly number[], module: stri...`)

```text
One static_configs group per probe module: a job's `params:` block can
only carry one module for every target underneath it, so two modules in
one job need `__param_module` set as a target label instead -- a label
named `__param_<x>` becomes that query parameter at scrape time, which is
how blackbox_exporter's own multi-module examples do it.
```

## Block 25 (above `const EDGE1_SERVICE_LABELS = targetLabels({ name: 'edge1', expectedUp...`)

```text
Labels for services set up as inline scrape configs, expected to answer.
Each constant names a specific host and sets expected_up=true directly,
rather than deriving from MonitoredHost. See
render.md#edge1_service_labels--app1_service_labels for why
`alertmanager` and `prometheus` are both labelled `true` even though
a Prometheus outage can never actually be observed this way.
```

## Block 26 (above `function nodeTarget(host: MonitoredHost): string {`)

```text
The scrape config for one estate host's node_exporter. `edge1`'s own
exporter is a service in this same Compose project, reached by name;
`app1` and `db1` have no compose service here -- they are other hosts on
the private network, reached by the address plan's fixed address.
```

## Block 27 (above `export interface PrometheusConfigOptions {`)

```text
Whether the config scrapes demo1's exporter. Off for the config Prometheus
loads by default: a `tls_config` names three files, Prometheus reads each at
load, and the pin among them (`ca.crt`) exists on edge1 only once the owner
has set `host_tls_identity_peer_cert`. Without it the whole stack stops, so the
config that names the files is a second rendering, delivered in place of the
first only when that value is set (render.md#demo1s-node-target).
```

## Block 28 (above `'      - alert: RateLimitDeclinesSustained',`)

```text
In `estate` rather than a probes-style group: this reads a
Caddy-emitted counter local to edge1, the same class of signal as
ServiceFlapping above, not an external blackbox_exporter result.
Not scoped to members_magic_link_per_ip -- posture.ts's `rateLimit`
is 'enforcing', and the expression has no zone label at all, so the
general zones are covered with the magic-link one. It deliberately
excludes 172.16.0.0/12 keys, so real clients collapsed onto a Docker
bridge address would not raise it: the blackbox probes seeing 429 are
the tripwire for that.

Sustained, not instantaneous: an internet scanner tripping the
throttle is the expected, handled case, because CrowdSec bans it
(a 4h ban) within a few minutes and the declines stop. CrowdSec's
Prometheus metrics, which the `crowdsec` job already scrapes, carry no
per-address series (cs_active_decisions has only reason, origin and
action labels), so a key with an active ban cannot be subtracted here
and a new exporter is not worth it for one warning. The rule requires
the decline rate to persist instead: increase() over 10m must stay
above zero for 30m running, so a burst fires it only if it lasts more
than 20 minutes (30m for, less the 10m window the expression keeps
reading true after the last decline). That is longer than a burst
CrowdSec bans, and a key that keeps declining past that point is one
CrowdSec did not ban. Warning, with no owner_action and no page
register entry, so it routes to the on-host mailbox only.
```

## Block 29 (above `'      - alert: EdgeBanIssued',`)

```text
Owner ruling 26 Nov: a ban is never a page. This is a warning, so it
reaches the on-host mailbox (the warning route) and no ntfy receiver;
the page register holds the entry dormant. Each ban is still its own
alert (decision_id), and the rule still names no address. The
classifier's staleness alert, EdgeBanOwnerStale, still pages on its own.
Why owned bans were once paged: hetzner/edge/render.md, "Being told
about a ban".
```

## Block 30 (above `'      - alert: AppSecFailingOpen',`)

```text
The edge lets a request through uninspected when its AppSec checker is
slow or down (posture.md, RUNBOOK-edge.md section 10b). The signal is
Caddy's own counter, `crowdsec_appsec_lapi_requests_failures_total`,
which the bouncer keeps and the rendered Caddyfile exposes through
`enable_caddy_metrics`. Why this signal, its limits, and how the
threshold and `for:` were chosen are in RUNBOOK-monitoring.md, section
"Responding to the AppSec fail-open alert".

More than 5 failures in a 5-minute window, held for 10 minutes, so a
short restart stays silent. owner_action routes it to the off-host
mailbox, not a page: the edge keeps serving and the IP ban list and
throttle still hold.
```

## Block 31 (above `'  - name: reporting-clock',`)

```text
The migration replica on db-t1, read through db1's tunnel. Every rule
is scoped to expected_up="true" so nothing fires before the tunnel is
installed. See render.md#the-replica-tunnel-rule-group.
The reporting clock a tier-two match starts: 24 hours from the moment the
match sealed. The alarm fires REPORTING_CLOCK_ALARM_SECONDS after the
clock starts, so a person is paged before the 24 hours run out. The series
exists only while the clock runs: a recorded report removes it, and a
tier-one freeze never starts one, so neither can fire this rule. Routed
as the page register's tier-two entry, never to the operational digest.
Its metric name is a proposed contract, listed under EXTERNAL_METRICS in
metricCrosscheck.ts, because no producer exports it yet.
```

## Block 32 (above `'    rules:',`)

```text
One group, not two. Producers: backup_worker.py and state_copy.py,
both on ops1; dump_nightly.py on db1 writes the lock gauges under
tenant="db1-all-databases" and its own run-status pair, never
backup_worker_last_success_timestamp_seconds.
TenantBackupAgeHigh is the producer-side signal, not a liveness
check; the or absent(...) branch covers the metric family vanishing
entirely. Warning, never page, off-host receiver. See
render.md#the-backup-rule-group.
```

## Block 33 (above `'      - alert: RestoreDrillUnitFailed',`)

```text
The weekly restore drill's own failure, from the OnFailure= the backup_restore
Ansible role gives the drill unit. systemd runs a small unit that touches
restore_drill_unit_failed.prom in the textfile directory; node_exporter reports the
file's mtime. The mark counts only while it is newer than the drill's own last-run
time, so the next run that writes its metrics clears it, and a drill that has never
written any (a crash before the first write) stays marked. Warning with no owner_action,
like the rest of this group: the on-host mailbox is the route, and the exact owner_action
list in render.test.ts is the owner's call to widen. See render.md#the-backup-rule-group.
```

## Block 34 (above `'      - alert: RingControllerHoldOpen',`)

```text
The ring controller's hold gauges, a textfile node_exporter reads on ops1. A hold is an
operational alert and an incident, never a page: both rules are warning and neither has a
route beyond the off-host mailbox. RingControllerHoldOpen fires while any hold is open.
RingControllerHoldUnfiled fires when the oldest hold with no filed incident item is over an
hour old, which means the tracker has refused or the key is not placed. No `for:`, as for the
restore drill: the gauge is rewritten at each change and is flat otherwise.
```

## Block 35 (above `'      - alert: RingControllerHoldGaugeStale',`)

```text
The gauge's own age, from node_exporter's textfile collector. The hold sink rewrites the gauge each
tick; when it stops, or its timer is held off, the file keeps its last values, so an open hold would
read as current for ever. The rule fires only while a hold is open, so a host with no hold does not
alert on a frozen gauge. Warning, never paging; no `for:`, as for the other hold rules.
The threshold is two hours (7200 s), above the longest tick: a tick runs 67 to 90 minutes and
refreshes the gauge only at its start and end, so a 30-minute threshold fired on a healthy host
during every long tick with a hold open.
```

## Block 36 (above `'      - alert: BackupLockWaitHigh',`)

```text
Not `notify: on-host`: unlike an SNDS or mail-deferral alert, nothing
about this signal depends on a route that avoids mx1.

No `for:` -- unlike every other alert in this group. The gauge is
written once per tenant per night and otherwise flat, so there is no
scrape-to-scrape flapping to debounce, and paging on the very next
scrape after a bad wait is the intended behaviour, not a shortcut.
```

## Block 37 (above `'      - alert: DbNightlyDumpStale',`)

```text
The source side of db1's own backups: its nightly dump and its binlog
shipping, from the status files those two scripts write to db1's
textfile directory (branchLeft/ghost-platform db/provision). The rules
above read the control host's copy; these read db1 itself. Same
severity and route as the rest of this group. Thresholds follow the
two systemd timers; the arithmetic is in each description.
```

## Block 38 (above `'      - alert: ControlPlaneBackupStale',`)

```text
The control plane's own database backup, from the two textfile gauges the program writes on
ops1 (ansible/roles/control_plane_backup): its per-stage success times, and the time the nightly
unit last failed, written by the unit its OnFailure= starts. Warnings, same route as the group.
Neither uses absent(): the role's timer is off until the owner's apply turns it on, and a rule
that fired for a backup nobody has switched on would be noise. See render.md#the-backup-rule-group.
```

## Block 39 (above `'      - alert: BinlogPullGap',`)

```text
The tenant database host's binary-log pull, from the textfile gauges the program the binlog_pull
Ansible role installs writes on ops1 after every run. The gap rule is the control of the pull:
a log that was skipped or failed leaves a hole or an unshipped log, and the pull publishes both
counts, so the alert needs no second source. No absent(): the timer is off until the owner's
apply turns it on. Warnings, same route as the group. See render.md#the-backup-rule-group.
```

## Block 40 (above `'  - name: compose-units',`)

```text
The compose template's own units (hetzner/provision/branchleft-compose@.service), read from the
node exporter's systemd collector, which node-exporter.service limits to those instances and
switches the restart counter on for. Both are warnings, so email and never a page, and both are
scoped to expected_up="true" as the scanner group is. edge1's exporter is the Compose container
and has no systemd bus, so these see app1, db1 and ops1 only. See render.md#the-compose-unit-rule-group.
```

## Block 41 (above `'  - name: scanner',`)

```text
The scanning storage adapter's own metrics, written by each tenant's
Ghost process as a node_exporter textfile. Every rule is scoped to
expected_up="true" on the node target, so nothing fires for a host
whose exporter is not yet confirmed live, and none uses absent():
a host with no scanner series is not a fault. See
render.md#the-scanner-rule-group for the series contract.
```

## Block 42 (above `'      - alert: MailCertificateExpiringSoon',`)

```text
Warns before mx1's certificate expires. Stalwart renews automatically,
so a failed renewal shows only at hard expiry. Warning, not critical:
the certificate still serves until expiry. A separate alert from
TLSCertificateExpiringSoon because its alertname names the mail path,
as MailHostDown does.
```

## Block 43 (above `'  - name: mail-delivery',`)

```text
Stalwart's own counters, not a blackbox result: `probes` above watches
whether mx1 answers, this group watches what it does with the mail it
accepts. A host that is up and bouncing everything is indistinguishable
from a healthy one at the socket, and the difference is the whole of
the sender-reputation question.
```

## Block 44 (above `'    rules:',`)

```text
Not folded into `probes` above: those alerts watch probe_success, an
external vantage point on the estate's own services. This one watches
whether Alertmanager's own delivery mechanism is working -- a property
of the pipeline that carries every other alert here, not of anything
it probes -- so it gets a group of its own rather than borrowing one
that means something else.
```

## Block 45 (above `export function renderAlertmanagerEmailTemplate(): string {`)

```text
The alert email body. Alertmanager's own default template links to
`.ExternalURL`, which without --web.external-url is the container's
hostname (an address no mail client can open), and to each alert's
`GeneratorURL`, which is Prometheus's equally unreachable one. Neither
service is exposed, so this body carries no link at all.
```

## Block 46 (above `export function renderAlertmanagerTemplate(`)

```text
Alertmanager's config template, its placeholder tokens substituted by
`stack/render_alertmanager_config.py` on the host before every start.
See render.md#renderalertmanagertemplate for the token list and why
`register` defaults to the committed `PAGE_REGISTER`. While the classifier
is not installed (`edgeBanOwnerEnabled` false) the staleness alert is
discarded rather than paged.
```

## Block 47 (above `'    - matchers:',`)

```text
Every critical alert pages the owner's phone, as well as going where it
went before. `continue: true` lets the walk go on to the routes below,
and the email route that follows exists because a matching child stops
the root receiver from applying: without it a plain critical alert
would reach ntfy only. It excludes the two mail-host alerts, which have
their own email pair below, and on-host alerts, which must never leave
mx1.
```

## Block 48 (above `...renderPageTimingLines(6),`)

```text
The page timings, not the root's email ones: this node sends to the
phone with the page node and the owned-ban node, so a recovery notice
and a re-page are not held for an hour or a day. The owned-ban node
keeps its own, shorter-than-root timings and inherits the 24-hour
repeat. The email routes below are siblings and keep the slow ones.
```

## Block 49 (above `'      continue: true',`)

```text
`continue: true` on the route above, and this sibling after it: the
off-host recipient is host-supplied (ALERT_RECIPIENT_EMAIL) and a
critical alert reached no mailbox the owner reads through it. The
owner-read mailbox is the local one on mx1 that warnings already
reach, so a critical alert also lands there. Mail-host alerts are
excluded: they fire when mx1 is down, and have their own pair below.
```

## Block 50 (above `'    - matchers:',`)

```text
An alert whose fix needs the owner's own hands (a portal visit, a
spend, a dated expiry) also reaches the off-host mailbox, which the
owner reads; the on-host mailbox alone is one they do not. Label
driven (`owner_action`), so adding a rule never touches this tree.
`continue: true` sends the walk on to the on-host and warning routes
below, which still deliver exactly as before. Criticals are excluded:
they reach the off-host mailbox already, and a second route to the
same receiver would send the group twice.
```

## Block 51 (above `'    - matchers:',`)

```text
Two sibling routes on the same matcher, not one: Alertmanager's route
tree falls back to the root's own receiver (email) only when *no*
child route matches at all, so a single matching child with
continue: true does not also deliver to email -- continue only
widens the search to later siblings. The second route below is that
later sibling; it is what actually puts email back in the result for
these two alertnames. Order matters: continue: true lives on the
first, and removing it stops the walk before the second is ever
reached, losing email delivery for exactly the two alerts this PR
exists to keep reaching someone.
```

## Block 52 (above `...(discardRoute ? [discardRoute] : []),`)

```text
Rendered from the page register and nothing else -- see
`pageRegister.ts`. Empty when the register names no alertname to
route (every entry dormant or none delivered by Alertmanager), so no
stray route sits in the tree matching nothing.
While the classifier is not installed its staleness alert is discarded
here, before the generic route, which does not list it in that mode.
The owned-ban child comes next and does not continue: the generic
route below still lists EdgeBanIssued, so removing the child leaves
the page in place with the old grouping rather than silencing it.
```

## Block 53 (above `'        send_resolved: false',`)

```text
false, not true: the URL is the check's /fail endpoint, which always
marks it down regardless of payload -- there is no "/fail but
resolved" semantic on the Healthchecks.io side. Sending a resolved
notification here would just hit /fail again; recovery on this check
only ever comes from a plain ping to its base URL, which nothing in
this stack sends, by design -- an operator clears it once the
underlying cause is fixed.
```

## Block 54 (above `'      - alert: ProvisioningRunStopped',`)

```text
The provisioning controller's pass and the first-backup enrolment's run, and the relay, read
from the node exporter's systemd collector, which node-exporter.service limits to those units
as well as the compose instances. A run that stopped leaves its unit failed. The pass and the
enrolment run are timer-started every ten minutes, and while a run is going the unit is
activating, not failed, so the failed state has gaps. A run that ends cleanly leaves the unit
inactive. ProvisioningRunStopped therefore fires when a unit failed within three hours and has
had no clean end in the last 40 minutes, for 15 minutes: the gaps do not reset it, and one
failure that is followed by a clean end stays silent. The relay has its own rule, because no
timer starts it: it runs again only when the approvals or owners file changes, or after a
reboot, so ProvisioningRelayStopped says so. Warning, never page.
```

## Block 55 (above `'      - alert: ProvisioningStepStopped',`)

```text
The step-stopped gauge, a textfile the provisioning controller's pass program writes on ops1 after
each pass (node_exporter reads its directory). ProvisioningRunStopped says a unit failed; it does not
say which tenant or which step. This rule names both, from one line per run the pass judged stopped.
A run that is only waiting writes no line. The gauge keeps its last value between passes, so the
40-minute `for:` is the only delay: the run tries again every ten minutes and never gives up, and a
step that stays stuck keeps the line set. Steps such as remove-app-host-slot, drop-database or
take-final-export belong to a departure, so a stopped one there needs looking at. Warning, never page.
```

## Block 56 (above `'      - alert: MailCollectorOnOlderValue',`)

```text
The two mail collector gauges, textfiles the mail_collector Ansible role writes on ops1 on every
apply (node_exporter reads its directory). Both mean a customer's mail path is on a value that
was refused or is missing, and each has its own rule because they need different first moves:
a collector left running on an older value still sends, so the alert says the old value is in use
and must not be taken as switched off; a held-off collector sends nothing, and its mail waits on
the customer's own server. The host looks host-age-key and unit-status name the value and its
state. A warning, never a page, and it clears only after a delivery accepts both values.
```
