# RUNBOOK: provisioning Stalwart on mx1

Scope: gets Stalwart running, hardened and DKIM-capable on the mail delivery
host (`mx1.branchleft.co.uk`), provisions branchLeft's own mailboxes with
role-address forwarding, and provisions the dedicated submission-only SMTP
credentials the website contact form, the blog and the bulk-mail shim each
send with.

It does **not** touch `branchleft.co.uk`'s MX record — that is a manual DNS
change at the registrar, described under "The MX cutover" below. Read "What
this does not prove" at the end before relying on anything here for real mail
traffic.

The `mx1_stack` role (`ansible/roles/mx1_stack`) replaces scripts 30, 63, 65 and 70, but
`ansible/playbooks/mx1.yml` does not apply it, so those four steps are run by hand and nothing
here changes. The role's README says what it adds (a scoped recreate of
only the container whose host input changed, and a freshness read-back before it records a
stamp) and why it departs from script 63, which leaves Caddy running on an old Caddyfile after a
content-only change. Do not run script 70 by hand once the role has been applied.

## What the scripts do

All under `mail/provision/`, run in order by `run-all.sh`. Every script
checks current state before changing anything, so re-running the whole set
is safe — the only side effect of a clean re-run is confirming nothing
needed to change.

| Script                                                                                         | Does                                                                                                                                                                                                                                             |
| ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `00-harden-ssh.sh`                                                                             | Converged by the `host_baseline` role on mx1 via the gated pull (`ansible/playbooks/mx1.yml`). It is kept as the record of what the role reproduces; not run again. The `99-` ssh duplicate on mx1 is a known accepted duplicate, left in place. |
| `10-harden-updates-fail2ban.sh`                                                                | Converged by the `host_baseline` role on mx1 via the gated pull (`ansible/playbooks/mx1.yml`). It is kept as the record of what the role reproduces; not run again.                                                                              |
| `20-install-docker.sh`                                                                         | Converged by the `host_baseline` role on mx1 via the gated pull (`ansible/playbooks/mx1.yml`). It is kept as the record of what the role reproduces; not run again.                                                                              |
| `docker-compose.yml`                                                                           | Pins `stalwartlabs/stalwart:v0.16.17` and its image digest (`@sha256:a8108e19…`). Publishes 25/443/465/587/993 on all interfaces (matching `mail/firewall.ts` exactly) and 8080 on `127.0.0.1` only.                                             |
| `30-deploy-stalwart.sh`                                                                        | Copies the compose file to `/opt/stalwart` and runs `docker compose up -d`; waits for the container's own healthcheck.                                                                                                                           |
| `40-configure-stalwart.sh` / `configure_stalwart.py`                                           | Reconciles Stalwart's _own_ settings (see below) via its JMAP-style management API — network listeners, the ACME provider, the domain's SAN list and ACME provider reference, HTTP access control, the log tracer, and the report schedule.      |
| `50-provision-mailboxes.sh` / `provision_mailboxes.py`                                         | Creates branchLeft's mailboxes (`MAILBOXES`) and the role-address Sieve forwarding scripts (`ROLE_ADDRESSES`). See "Mailbox provisioning" below.                                                                                                 |
| `60-provision-website-submission-credential.sh` / `provision_website_submission_credential.py` | Creates the website contact form's dedicated, submission-only SMTP credential (send-as `info@`). See "Website submission credential" below.                                                                                                      |
| `61-provision-blog-submission-credential.sh` / `provision_website_submission_credential.py`    | Same script as `60-...sh`, parameterised via environment variables for the blog's dedicated, submission-only SMTP credential (send-as `blog@`) instead. See "Blog submission credential" below.                                                  |
| `62-provision-shim-submission-credential.sh` / `provision_website_submission_credential.py`    | Same script again, parameterised for the mailgun-shim's own bulk-mail submission credential (send-as `blog@`, independently revocable from `61`'s transactional one). See "Mailgun shim (bulk mail)" below.                                      |
| `63-deploy-mailgun-shim.sh` / `render_shim_env.py`                                             | Installs and starts the mailgun-shim + Caddy compose stack (`shim-compose.yml`, `Caddyfile`) behind TLS on `8443`. See "Mailgun shim (bulk mail)" below.                                                                                         |
| `64-provision-alerting-submission-credential.sh`                                               | Provisions Alertmanager's submission-only SMTP credential (send-as `alerts@`). Same script as 60/61/62, different parameters. Runs _before_ `63` in `run-all.sh` — see "Alerting submission credential" below.                                   |
| `65-install-local-resolver.sh`                                                                 | Installs `unbound` as a loopback-only, fully recursive resolver (no forwarders) so DNSBL queries originate from mx1's own IP. Leaves `/etc/resolv.conf` alone. See "Local recursive resolver" below.                                             |
| `70-schedule-dnsbl-check.sh`                                                                   | Idempotently installs the hourly `/etc/cron.d/dnsbl-check` entry that runs `check_dnsbl_blocklist.py`. See "DNSBL blocklist monitoring" below.                                                                                                   |
| `check_dnsbl_blocklist.py`                                                                     | Not part of `run-all.sh` directly (what the cron entry above runs) — checks mx1's IP against four DNSBLs, logs findings and also forwards each run to a Healthchecks.io check. `--status` pings nothing. See "DNSBL blocklist monitoring" below. |
| `rotate_admin_credential.py`                                                                   | Not part of `run-all.sh` — a standalone, on-demand rotation for the admin credential. See "Rotating the admin credential" below.                                                                                                                 |
| `list_and_clear_blocked_ips.py`                                                                | Not part of `run-all.sh` — lists (`--list-only`), and clears specific (`--ip`, repeatable) or all (`--all`) IPs Stalwart's own scan-ban has blocked. See "Scan-ban" below.                                                                       |
| `trigger_acme_renewal.py`                                                                      | Not part of `run-all.sh` — manually triggers a certificate renewal check. See "What remains owner-gated" below; normally unnecessary, since renewal is self-scheduled.                                                                           |
| `provision_sending_domain.py`                                                                  | Not part of `run-all.sh` — on demand, one sending domain per run (the demo domain, then any tenant's). Creates the domain and its one Manual DKIM key, never touches an existing one. See "Sending domains" below.                               |

Run the whole set:

```bash
scp -i ~/.ssh/id_ed25519_hetzner -r mail/provision/. root@mx1.branchleft.co.uk:/root/mail-provision
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'find /root/mail-provision -type d -name __pycache__ -prune -exec rm -rf {} + && chmod +x /root/mail-provision/*.sh /root/mail-provision/*.py && /root/mail-provision/run-all.sh'
```

**The trailing `/.` on the `scp` source is load-bearing**, the same way it is
in `hetzner/RUNBOOK-provision-host.md`. `/root/mail-provision` already exists on
any host that has been provisioned once, and without the `/.` a recursive copy
nests the tree at `/root/mail-provision/provision/` rather than replacing it --
leaving the old scripts exactly where the next line executes them. That failure
is silent: the previous `provision_mailboxes.py` runs, finds every mailbox it
knows about already present, and prints `no-op`, which is indistinguishable
from success.

(No CI/CD path deploys these scripts. `.github/workflows/ci.yml`'s
`mail-typecheck` job type-checks the Pulumi program and its
`mail-provision-checks` job shellchecks these scripts and runs their unit
tests, but neither touches the host. Deploying them is a manual `scp` + `ssh`.)

## Why a Python script, not a TOML file, is "config-as-code" here

Stalwart is often described as offering "TOML config-as-code". That is **not
quite what the installed version (0.16.17) does**. The only file at `/etc/stalwart/` is a
JSON stub naming the storage backend (RocksDB, path, buffer sizes) — a
one-time bootstrap descriptor, not a config file you hand-edit. Every other
setting (network listeners, ACME providers, DKIM keys, domains) is a
database-backed object, read and written through the same JMAP-style
method-call API Stalwart uses for email itself (`POST /jmap`, methods named
`x:<ObjectType>/get` and `x:<ObjectType>/set` — the `x:` prefix marks a
Stalwart-specific "registry object" rather than a JMAP-standard one like
`Email/get`).

`configure_stalwart.py` is the config-as-code artifact for that reason: it
computes the exact diff between live state and the state this platform
needs (pure functions, unit-tested in `test_configure_stalwart.py` with no
network access), and only issues the JMAP calls a diff actually requires. A
second run against already-reconciled state makes five `get` calls and no
`set` calls at all.

**This matters beyond tidiness**: an earlier version of this script fixed
the "admin app reachable on 443" problem below by changing that listener's
`protocol` to `smtp`, which happened to also silently disable ACME on that
listener and broke every certificate issuance until the mistake was found.
Because the fix now lives in this script rather than as a one-off change
made by hand on the box, a rebuild can't lose it — see "The ACME decision"
below for the incident and the corrected mechanism.

### What it reconciles, and why

Stalwart's own setup wizard (triggered automatically on first boot against
empty volumes) already gets most of this right from the `STALWART_HOSTNAME`
env var alone — it infers `branchleft.co.uk` as the mail domain, generates
two DKIM keys, and registers a Let's Encrypt ACME account with
`challengeType: tls-alpn-01` as its own default (see "The ACME decision"
below — Stalwart picked the same challenge type this brief's own evaluation
landed on, independently). What it does _not_ get right for this host, all
fixed by the script:

1. **The default `https` (443) listener serves the webadmin app**, making
   the admin UI and JMAP internet-reachable on 443 the moment that port
   opens, which this deployment must not do. The listener's `protocol` stays
   `http` (ACME depends on that — see "The ACME decision"); instead the
   script sets the `Http` singleton's `allowedEndpoints` rule to deny any
   request arriving via the `https` listener with `421`. Verified:
   `curl -k https://<host>/` against this listener returns `421`, not a
   302 to `/account`.
2. **No STARTTLS submission (587) listener exists by default**, despite
   587 being in `mail/firewall.ts`'s rule set and in the transactional-mail
   design this platform sends through. The script creates one.
3. **The ACME provider's fields aren't asserted, only assumed correct.**
   Bootstrap happens to default to the right challenge type and directory
   today, but nothing kept that true if a future Stalwart version changed
   its defaults, or if a field drifted from manual testing (this round's
   own postmortem involved a temporary staging-directory provider that had
   to be cleaned up by hand). The script now checks and corrects
   `challengeType`, `directory`, `contact`, `renewBefore`, `maxRetries`
   and `reuseKey` field-by-field, keyed on `directory` since
   `AcmeProvider` objects have no name field.
4. **The DKIM domain's ACME certificate only covers `branchleft.co.uk`**,
   not `mx1.branchleft.co.uk` — the actual hostname every mail listener's
   TLS handshake presents via SNI — and its `acmeProviderId` isn't
   asserted to actually match the provider the script manages. The script
   adds the missing SAN and corrects the provider reference together.

It also switches the log tracer from Stalwart's default (a file under
`/var/log/stalwart/`, a path this deployment never mounts anywhere durable,
so those log lines go nowhere) to stdout, so `docker logs
stalwart` shows live activity — this is what let the ACME/TLS evidence
below get captured at all.

Two listeners the wizard creates by default (`pop3s` on 995, `sieve` /
ManageSieve on 4190) are removed — neither protocol is in scope here and
neither port is in `mail/firewall.ts`, so there is no reason to leave the
protocol handler running.

`smtp` (25), `submissions` (465) and `imaps` (993) are left exactly as the
wizard creates them.

## The ACME decision: TLS-ALPN-01

The original planned inbound set (25/465/587/993) includes neither 80 nor
443, but Stalwart's certificate issuance needs an ACME challenge to reach it
somehow. Evaluated against Stalwart's actual
source (`stalwartlabs/stalwart` main, `crates/common/src/network/acme/` and
`crates/common/src/network/tls.rs`), not just its docs:

- **HTTP-01** — needs port 80. Nothing in this design runs an HTTP service
  on 80, and opening it would add a second unrelated port purely for a
  one-time-per-renewal challenge.
- **DNS-01 / DNS-PERSIST-01** — needs a DNS provider Stalwart can write TXT
  records to via API (`crates/registry/src/schema/structs.rs`'s
  `DnsServer` object), so this host would hold a write credential for the
  zone — the one that also carries its MX, SPF and DKIM records.
  DNS-PERSIST-01 avoids _per-renewal_ DNS writes but still needs one
  real API-driven write to establish the persistent record in the first
  place, per Stalwart's own `AcmeProvider`/`DnsServer` config shape. Ruled
  out, matching the brief's own instinct to avoid it. The zone's DNS API is
  `hetzner/dns/`'s; this is a choice not to use it here, not an absence.

- **TLS-ALPN-01** — needs port 443 reachable, nothing else. RFC 8737 fixes
  the CA's validation connection at port 443 specifically (not
  configurable, by any implementation).

**Decided: TLS-ALPN-01.** One port (443), no DNS-provider API dependency,
and it's what Stalwart's own setup wizard already defaults to for this
exact shape of deployment (mail-only, no port 80) — independent
corroboration, not just this brief's own reasoning.

**Corrected mechanism (post-incident — the first version of this section
was wrong about which listener field gates ACME eligibility, and shipping
that mistake broke every issuance attempt until it was found and fixed).**
The `acme-tls/1` ALPN interception itself does run on any _implicit-TLS_
listener (`crates/common/src/network/tls.rs:105-190`) — but interception
is only ever _enabled_ for a listener whose declared `protocol` is
`"http"`. Confirmed from source
(`crates/common/src/network/listen.rs:47,128`):

```rust
let is_https = is_tls && self.protocol == ServerProtocol::Http;
// ...
let enable_acme = (is_https && server.has_acme_tls_providers()).then(|| server.clone());
```

An earlier fix set the 443 listener's `protocol` to `"smtp"` specifically to
keep the webadmin/JMAP app off that public port. That worked for the goal, but
as a side effect `is_https` became `false` for the listener, so `enable_acme`
was `None` for every connection to it — including real validation attempts
from Let's Encrypt. Every TLS-ALPN-01 authorization failed immediately with
`urn:ietf:params:acme:error:unauthorized: Cannot negotiate ALPN protocol
"acme-tls/1" for tls-alpn-01 challenge`: a clean, specific error, but the
repeated failures also tripped Let's Encrypt's failed-authorization rate
limit, which surfaced first and read like the root cause on its own.

**The actual fix keeps the 443 listener's `protocol` as `"http"`** (ACME
eligibility restored) and blocks the webadmin/JMAP app at the HTTP-request
layer instead, via the `Http` singleton's `allowedEndpoints` rule
(`configure_stalwart.py`'s `HTTP_DENY_HTTPS_LISTENER`). Confirmed from
source that this check (`crates/http/src/request.rs`'s
`parse_http_request`, calling `ctx.has_endpoint_access`) runs strictly at
the HTTP-request layer, _after_ `tls.rs`'s ACME interception has already
either served the challenge and closed the connection, or passed a
non-challenge handshake through — so this rule can never interfere with a
real validation, unlike the listener-protocol approach it replaces.

**`Http.useXForwarded` must stay off unless a trusted-proxy allowlist lands
in the same change.** The `421` rule exempts loopback callers, so tunnelled
admin access over `127.0.0.1` keeps working. That setting changes which
address the exemption treats as the caller's, and Stalwart applies no check on
which upstream is entitled to assert it — so turning it on without an
allowlist widens who the exemption covers. Nothing here needs it: this host
has no reverse proxy in front of it.

**Port 443 is in `mail/firewall.ts`** with a comment stating this exact
constraint. The apply:

```bash
cd mail && pulumi preview   # expect: one rule addition (443/tcp), nothing else
cd mail && pulumi up
```

This is the same firewall `RUNBOOK-import-mail-host.md` covers a two-step
import for; 443 is part of the target rule set that runbook's step 6 applies.
If the import has not run at all, 443 lands in the same `pulumi up` that opens
25/465/587/993.

### Which challenge mx1 uses today, and `_acme-challenge.mx1`

**Read from main:** the challenge type mx1 is configured to use is TLS-ALPN-01.
`mail/provision/configure_stalwart.py` sets `"challengeType": "TlsAlpn01"` in
`ACME_PROVIDER_TARGET` (lines 125-132), and `_reconcile_acme_provider` (lines
518-531) corrects the live provider to that value on each run. The directory is
Let's Encrypt production (`ACME_DIRECTORY`, line 124).

**Not verified here:** the live server was not read for this record. The
reconcile step named above runs only when the configure program is run, and that
happens on request, not on a schedule (`ansible/roles/mail_reconcilers/README.md`).
So the live server matches main only as of the last configure run: a change merged
to main, or a change made by hand, stays as it is until the next one.

**`_acme-challenge.mx1`:** under the TLS-ALPN-01 configuration above, the
challenge is answered on port 443 and reads no `_acme-challenge` TXT record, so
this name is not needed by mx1's issuance. `hetzner/dns/zone.json` defines no
record called `_acme-challenge.mx1`. The name appears only in that file's
`probe_names` list (line 195). Adding or removing that name therefore cannot break
mx1's issuance, as long as main's configuration is what runs. Issuance still
depends on the zone in two other ways: the certificate authority finds mx1 through
its address records (A and AAAA), and it checks any CAA record that applies to the
name (`zone.json` holds none today). A zone change that alters either can stop a
renewal. The separate port-80 HTTP-01 issuer for the shim is a different
certificate; see "ACME coexistence" below.

## Mailbox provisioning script: design notes

Provisions branchLeft's own mailboxes on Stalwart:
real mailbox accounts for every local part in MAILBOXES, plus a per-mailbox
Sieve script on each address in ROLE_ADDRESSES that copies inbound mail to
rob@ (`redirect :copy`, RFC 3894).

Mailbox accounts use the same "x:<Type>/get" / "x:<Type>/set" registry API
family configure_stalwart.py already uses for listeners/domains
(`x:Account/set`), but the per-mailbox Sieve script does not: despite the
name, `x:SieveUserScript` is an admin-managed _global_ script (includable by
name via Sieve's `:global`, RFC 6609), not a per-mailbox filter. The actual
per-mailbox mechanism is the standard JMAP Sieve capability
(`urn:ietf:params:jmap:sieve`, `SieveScript/set`) via blob upload + activate.
See mail/RUNBOOK-mx1-provision.md#mailbox-provisioning for how this was
verified and the live request/response evidence.

Also note: `List<T>`-typed registry fields (`credentials`, `aliases`)
serialize as a JSON object keyed "0", "1", ... not a JSON array.

Idempotent: existing mailboxes are left alone (this script never rewrites a
password once set -- that is rotate_admin_credential.py's model, not this
one's); each role's Sieve script is left alone if a script of the same name
already holds the same content and is active, otherwise corrected. A second
run against fully-reconciled state makes only GET calls.

Mailbox passwords are persisted at MAILBOX_CREDENTIALS_PATH (mode 600,
root-owned, on-box only) _before_ the create call that sets them, not after
-- see resolve_mailbox_secret and _reconcile_accounts for why. Never
printed, never logged, never returned to the caller. See "Secrets" in
mail/RUNBOOK-mx1-provision.md.

## Mailbox provisioning

`dmarc@branchleft.co.uk` receives DMARC aggregate reports only. It has no forward to `rob@` and is deliberately not in `ROLE_ADDRESSES`: the reports are kept apart from people's mail, and `rob@` is not on that path (the owner's ruling on DMARC reports). It is a real mailbox like the others, so its generated password is recorded under the bare local part and never printed.

`50-provision-mailboxes.sh` runs `provision_mailboxes.py`, which creates real
mailbox accounts — `rob@`, `contact@`, `info@`, `sales@`, `complaints@`,
`abuse@`, `blog@`, `acme@`, `alerts@`, `noreply@`, `psl@` and `dmarc@` at `branchleft.co.uk` (`MAILBOXES`), and the delivery-outcome return path `outcomes@trypublicpress.co.uk` on the collector's domain (`RETURN_PATH_MAILBOX`, no forward; created only once that domain exists, which `provision_sending_domain.py` creates by hand, and until then the run logs a skip and the step is run again) — each with
its own storage, not an alias, and gives each role address (not `rob@`;
`ROLE_ADDRESSES`) a per-mailbox Sieve script that copies inbound mail to
`rob@` without suppressing the original delivery. `blog@` gets a mailbox and
the same copy-forward as the other role addresses; the credential the blog
uses to _send_ mail is a separate app password, see "Blog submission
credential" below. `acme@` is the mailbox the Hetzner edge's `ACME_EMAIL`
points at (`hetzner/RUNBOOK-edge.md`) — where Let's Encrypt sends
certificate-expiry warnings, so it needs the same real storage and copy-
forward as any other role address, not just an alias. `alerts@` is the account
Alertmanager's submission credential authenticates into and sends as
(`hetzner/RUNBOOK-monitoring.md`); what arrives _in_ it is bounces and replies
to alert mail, which is why it gets the same real storage and copy-forward. `psl@` is the contact address published in the Public Suffix List entry for
`sites.publicpress.co.uk`, where the list's maintainers send renewal and
removal notices, so it too needs real storage and the copy-forward.

**One mailbox on another domain.** `provision_mailboxes.py --domain DOMAIN
--only LOCALPART` creates exactly `LOCALPART@DOMAIN` and nothing else (for
example `--domain blog.branchleft.co.uk --only hello`); the domain must already
exist in Stalwart (`provision_sending_domain.py`). Both flags are required
together, `DOMAIN` must be in the script's `ALLOWED_DOMAINS` and `LOCALPART`
must match `[a-z][a-z0-9]{0,31}`, or it exits 2 with `refused, nothing written`
before it reads any credential. On a domain other than `branchleft.co.uk` the
mailbox always gets the copy-forward to `rob@branchleft.co.uk`, and its
generated password is recorded in `/root/.stalwart-mailbox-credentials` under
the full address, never printed. A second run is a no-op. With neither flag the
script is unchanged. A new domain is added to `ALLOWED_DOMAINS` in a reviewed
change, never taken from the command line.

**Every role script carries exactly one `redirect`, and that is a constraint
rather than a style.** Stalwart caps an untrusted Sieve script at
`maxRedirects` — [default `1`](https://stalw.art/docs/sieve/interpreter/untrusted/)
— redirections per execution, and `configure_stalwart.py` never materialises
the `SieveUserInterpreter` singleton, so the default applies. A second
`redirect` compiles, activates, and diffs clean on a re-run; it is dropped at
_delivery_, silently. So a copy to an address off this host cannot be added
here. Mail reaches an off-host address by being **sent** there — for alerting,
that is the monitoring stack's `ALERT_RECIPIENT_EMAIL` — which is also the
correct mechanism for a second reason: a plain Sieve `redirect` preserves the
original envelope sender and does no SRS, so forwarded mail fails SPF at the
receiving provider and costs mx1 reputation while its IP is still warming.

Any standard IMAP client reads these mailboxes: `<mail-host>` port 993
(SSL/TLS) for IMAP, port 587 (STARTTLS) for submission, username the full
address. There is no autoconfig record, so every client asks for the settings
manually.

### The API shape, and the trap in it

Confirmed from Stalwart's own source (`stalwartlabs/stalwart`), not by
analogy to `configure_stalwart.py`'s listener/domain endpoints, since those
are a different part of the API surface:

- **Mailbox accounts** are a registry object in the same `x:<Type>/get` /
  `x:<Type>/set` family `configure_stalwart.py` already uses —
  `x:Account/set`, `{"@type": "User", "name": <local-part>, "domainId":
<id>, "credentials": {"0": {"@type": "Password", "secret": <password>}}}`.
  The primary address is `name@domain` — Stalwart indexes it as a single
  global-unique `(name, domainId)` composite (`UserAccount::index` in
  `crates/registry/src/schema/structs_impl.rs`), no separate alias entry
  needed. One thing this got wrong on the first pass: `credentials` is a
  `List<Credential>` (`crates/registry/src/types/list.rs`), which serializes
  as a JSON **object** keyed `"0"`, `"1"`, ... — not a JSON array. Sending an
  array is silently the wrong shape for this field family (same convention
  `configure_stalwart.py`'s `subjectAlternativeNames` map already uses, just
  not obviously so from the field's own name).
- **Per-mailbox Sieve scripts are not `x:SieveUserScript`**, despite the
  name. That registry object is an admin-managed _global_ script, included
  by name into any account's own script via Sieve's `:global` extension
  (RFC 6609) — `tests/src/jmap/mail/sieve_script.rs` in Stalwart's own repo
  shows a `SieveUserScript` created under one account affecting delivery for
  an unrelated account, which is the tell. The real per-mailbox mechanism is
  the _standard_ JMAP Sieve capability (`urn:ietf:params:jmap:sieve`,
  `SieveScript/set` — draft-ietf-jmap-sieve, not a Stalwart-specific `x:`
  method): upload the script text as a blob, then create a `SieveScript`
  object referencing that blob, activating it in the same call via
  `onSuccessActivateScript`.

Captured against the live server (ids and blob hashes are this run's, not
stable across a rebuild):

```text
POST /jmap/upload/d/  (Content-Type: application/sieve)
  -> {"accountId": "d", "blobId": "eamcfltw...", "type": "application/sieve", "size": 57}

POST /jmap  {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"],
             "methodCalls": [["SieveScript/set", {
               "accountId": "d",
               "create": {"s": {"name": "forward-copy-to-rob", "blobId": "eamcfltw..."}},
               "onSuccessActivateScript": "#s"
             }, "0"]]}
  -> {"created": {"s": {"id": "b", "blobId": "ch7s9x33...", "isActive": true}}}
```

Note the blob id changes between upload and the created script — the
temporary upload blob gets promoted to a permanent one; reconciliation reads
back the _script's_ `blobId`, not the upload response's.

### Idempotency

> **Captured output, not current state.** The console transcript below is a
> record of one historical mx1 run, pasted into this runbook on 2026-08-17
> (commit `1509de5e`). The run it captured predates that date. It was never
> regenerated, so it does not reflect the current mailbox set: the set today is
> `MAILBOXES` in `mail/provision/provision_mailboxes.py`. Compare a live run
> against that list, not against this transcript.

`provision_mailboxes.py` follows `configure_stalwart.py`'s diff-before-write
pattern: an existing mailbox is never touched (this script does not rotate
passwords — that's `rotate_admin_credential.py`'s model, not this one's) and
each role's script is left alone once its content matches and it's active,
corrected otherwise (content drift, not just presence, is checked — the
script's content is downloaded and compared, not assumed from existence
alone). Run twice against a fully-reconciled box. The transcript below is a
**historical capture**. It is not regenerated and does not describe the current
mailbox set. The run it records had five mailboxes (`rob`, `contact`, `info`,
`sales`, `complaints`); that run predates the commit that first recorded this
transcript (`1509de5e`, 17 Aug 2026), where `MAILBOXES` already held seven. The
current set is `MAILBOXES` in `mail/provision/provision_mailboxes.py`, which has
since grown. Read the transcript for its shape, not as the count to expect today:

```console
$ ssh root@<mail-host> /root/mail-provision/50-provision-mailboxes.sh
provision_mailboxes: created mailbox info@branchleft.co.uk (id e)
provision_mailboxes: created mailbox sales@branchleft.co.uk (id f)
provision_mailboxes: created mailbox complaints@branchleft.co.uk (id g)
provision_mailboxes: forwarding script for contact@branchleft.co.uk already up to date, no-op
provision_mailboxes: created and activated the forwarding script for info@branchleft.co.uk
provision_mailboxes: created and activated the forwarding script for sales@branchleft.co.uk
provision_mailboxes: created and activated the forwarding script for complaints@branchleft.co.uk

$ ssh root@<mail-host> /root/mail-provision/50-provision-mailboxes.sh
provision_mailboxes: all five mailboxes already exist, no-op
provision_mailboxes: forwarding script for contact@branchleft.co.uk already up to date, no-op
provision_mailboxes: forwarding script for info@branchleft.co.uk already up to date, no-op
provision_mailboxes: forwarding script for sales@branchleft.co.uk already up to date, no-op
provision_mailboxes: forwarding script for complaints@branchleft.co.uk already up to date, no-op
provision_mailboxes: nothing left to reconcile
```

(`rob@` and `contact@` pre-existed from earlier API exploration, so the first
run above shows exactly the mixed "some already there, some new" case a real
re-run hits.)

### Live validation

> **Captured result, not current state.** The table below was recorded on
> 2026-08-17 (commit `1509de5e`) from the same historical run as the
> idempotency transcript above. It covers the four forwarding pairs that existed
> then, not the current forwarding set.

Forwarding is proven rather than assumed (captured on or before 17 Aug 2026,
for the four role addresses that existed then; the table below is a historical
record, not the current role set in `ROLE_ADDRESSES`): send a real message to each role
address and confirm it lands both there and in `rob@`. Done via
authenticated SMTP submission against
`127.0.0.1:465` on mx1 (the same listener external clients would use — see
`mail/firewall.ts`), authenticated as `rob@branchleft.co.uk`, one message per
role address with a unique per-message nonce in the subject so delivery
can be attributed unambiguously. Delivery is confirmed by an
admin-impersonated `Email/query` + `Email/get` against each mailbox (the
admin credential's `Impersonate` permission covers standard JMAP mail
methods the same way it covers the `x:` registry ones) — not IMAP, since the
JMAP admin API this repo already depends on for everything else covers it
without a second protocol. Result, all four pairs:

| Role address | Landed in role mailbox | Copy landed in rob@ |
| ------------ | ---------------------- | ------------------- |
| contact@     | yes                    | yes                 |
| info@        | yes                    | yes                 |
| sales@       | yes                    | yes                 |
| complaints@  | yes                    | yes                 |

`dmarc@` has no forward, so its check is the reverse of the table: send one
test message to `dmarc@branchleft.co.uk` the same way, with a unique nonce in
the subject, then run the same admin `Email/query` against `dmarc@` and
against `rob@`. It passes only if the message is in `dmarc@` and `rob@` holds
no copy of it.

`rob@` received exactly the four expected copies and nothing unaccounted
for; each role mailbox received exactly its own test message. No credential
material was printed at any point in this process — the mailbox password
used to authenticate was read from `/root/.stalwart-mailbox-credentials` and
handed directly to `smtplib`, never echoed.

## The MX cutover

The zone is now declared record for record in `hetzner/dns/`, whichever
provider is currently authoritative for it (`hetzner/dns/RUNBOOK-dns-cutover.md`
covers moving that authority itself). The change below is still made by hand,
at whichever provider that is: what follows is the shape of it, not a record
of any particular zone's contents.

Audit the zone first, against at least two public resolvers, over both UDP and
TCP — `+tcp` rules out a UDP-truncated answer hiding additional records:

```bash
dig +short MX branchleft.co.uk
dig +short +tcp MX branchleft.co.uk
dig +short TXT branchleft.co.uk
dig +short TXT _dmarc.branchleft.co.uk
dig +short CAA branchleft.co.uk
```

The change itself is one record removed and one added:

| Record | Target                     |
| ------ | -------------------------- |
| MX     | `10 mx1.branchleft.co.uk.` |

**SPF is not part of this step.** Receiving on the new host is independent of
where mail is sent from; changing SPF before the outbound path moves would
break sending for no gain.

### Before treating the cutover as safe

**Wait a full TTL from the moment the record changes, regardless of what
traffic looks like.** Traffic counters are not a safe signal: what they measure
is bot traffic turning over, not resolver caches expiring, and they read as
drained well before it is actually safe. A separate cutover on this platform
also found a record type nobody was tracking still routing real traffic into a
path believed retired, a full day later.

**Check the outgoing provider's own admin console** for any mailbox, alias or
group at the domain beyond the ones provisioned here. MX is domain-wide, so a
repoint silently stops inbound mail for anything that provider still handles.

## Website submission credential

`provision_website_submission_credential.py` is parameterised via three
environment variables — `SEND_AS_LOCAL`, `CREDENTIAL_LABEL`,
`APP_PASSWORD_DESCRIPTION` — so the same script provisions every
submission-only credential this platform needs. This section covers the
mechanism in full, using the website's credential (`60-...sh`, the original,
default-parameterised invocation) as the worked example; "Blog submission
credential" below covers the second invocation (`61-...sh`) and only the
parts that differ.

`60-provision-website-submission-credential.sh` runs
`provision_website_submission_credential.py` with its default parameters,
creating a dedicated SMTP credential for the website's contact form:
it can authenticate and send as `info@branchleft.co.uk`, and nothing else —
it cannot read `info@`'s mailbox, or any mailbox, via IMAP. This is what
fills `CONTACT_SMTP_USER`/`CONTACT_SMTP_PASSWORD` in the website repo's
production Pulumi config; setting that config is the platform owner's, not this repo's (see
"Retrieving the credential" below).

### Why a credential on the existing info@ account, not a new one

Two things were checked against Stalwart's own source before building this,
not assumed by analogy to mailbox-account creation:

1. **No separate "submission-only" principal type exists.** The registry's
   `AccountType` enum is only `User`/`Group`
   (`crates/registry/src/schema/enums.rs`). A brand-new account was the
   first design tried — call it `svc-website-contact`, restricted to send
   only as `info@branchleft.co.uk` via an `EmailAlias`. **It doesn't work**:
   both an account's own primary address and every `EmailAlias` register
   the _same_ global-unique `(name, domainId)` index
   (`Property::Email` in `UserAccount::index` and `EmailAlias::index`,
   `crates/registry/src/schema/structs_impl.rs`) — and `info@branchleft.co.uk`
   is already claimed as the real `info@` mailbox's own primary address. A
   second account can't also claim it as an alias; Stalwart rejects the
   collision.
2. **The mechanism that does work is a _secondary credential_** — an "app
   password" — **attached to the existing `info@` account**, created via
   `x:AppPassword/set` (a distinct registry object, `ObjectType::AppPassword`,
   from the account's own `credentials` list — passing a secondary
   credential there directly is explicitly rejected: "Secondary credentials
   cannot be set directly",
   `crates/jmap/src/registry/mapping/principal.rs`). The server generates
   and returns the secret exactly once, in the create response — same as
   any real app-password flow, it can never be retrieved again.

This sidesteps the alias collision entirely: authenticating with this app
password already makes `authenticated_as` equal to `info@branchleft.co.uk`
(it's the same account), so Stalwart's sender-restriction check
(`must_match_sender`, next section) is satisfied trivially, no alias needed.
The account's _own_ password credential (the real one, from "Mailbox
provisioning") is completely untouched by any of this — a human can still
IMAP into `info@` normally with it, verified live (see below).

### Sender restriction: must-match-sender

The generic concept here is a "sender-login map". Stalwart's actual mechanism
is `MtaStageAuth`'s `mustMatchSender` expression
(`crates/common/src/config/smtp/session.rs`,
`crates/smtp/src/inbound/mail.rs`). **It already defaults to `true`** when
unconfigured (`MtaStageAuth::ctx_must_match_sender`'s default expression,
`crates/registry/src/schema/structs_impl.rs`) — nothing on this box has
ever overridden it, and nothing here does either, so no global config change
is needed. The check: on `MAIL FROM`, if the address doesn't equal
`authenticated_as` and isn't in `authenticated_emails()` (the account's own
primary address plus its enabled aliases), the session gets `501 5.5.4 You
are not allowed to send from this address.` — verified live, below.

### IMAP is blocked for this credential specifically, not the account

An app password's own `permissions` field
(`CredentialPermissions::Disable`) clears listed permissions from a _copy_
of the account's effective permissions, scoped to sessions authenticated
with that one credential (`crates/common/src/auth/access_token.rs`) — every
other credential on the same account (here, `info@`'s real password) is
unaffected. This credential disables exactly `imapAuthenticate` — the
permission IMAP's own `LOGIN`/`AUTHENTICATE` handlers assert before
anything else runs (`crates/imap/src/op/authenticate.rs`,
`crates/imap/src/op/login.rs` — both converge on the same
`Session::authenticate()`, so both commands are blocked identically).

### Live validation

All captured against the actual box, using the credential this script
itself generated (not a hand-poked one — the credential was destroyed and
recreated via a real, fresh `60-provision-website-submission-credential.sh`
run specifically to prove this):

- **SMTP submission succeeds.** Authenticated on 587/STARTTLS as
  `info@branchleft.co.uk` with this app password, sent a real message —
  accepted and delivered.
- **Sending as a different address is rejected.** Same session,
  `MAIL FROM:<contact@branchleft.co.uk>` → `501 5.5.4 You are not allowed
to send from this address.`
- **IMAP login is rejected, distinctly from a wrong password.** A genuinely
  wrong password against `info@branchleft.co.uk` gets a normal tagged
  response: `a1 NO [AUTHENTICATIONFAILED] Authentication failed`. This
  credential's _correct_ password instead gets the connection closed
  immediately with no response at all — a stricter, different rejection,
  confirming the permission check is what's firing, not a credential
  mismatch.
- **The real `info@` password is unaffected.** IMAP login with `info@`'s
  own password (from "Mailbox provisioning") succeeds normally:
  `a1 OK [...] Authentication successful`.
- **Idempotency**: `60-provision-website-submission-credential.sh` run
  twice from a clean slate (credential destroyed, local record deleted)
  — first run creates it, second run:

```console
  provision_website_submission_credential: already provisioned, no-op
```

### Retrieving the credential

Stalwart returns the secret exactly once, in the create response, and
`provision_website_submission_credential.py` persists it to the root-only
service-credentials file named by its own `CREDENTIALS_PATH` constant, one
line per credential keyed by `CREDENTIAL_LABEL`.

The operator reads it from that file directly, on the host, and pastes it into
wherever the sending service reads its configuration from. It never touches
this repository, a pull request or a chat transcript. Submit via 587
(STARTTLS) or 465 (implicit TLS), matching `mail/firewall.ts`'s open ports.

### If the create response is lost (the credential-loss-analogous case)

`provision_mailboxes.py`'s credential-loss fix (persist the secret to disk
_before_ the network call that sets it) doesn't transfer directly here —
Stalwart, not this script, generates the app-password secret, so there's
nothing to persist until the create call actually returns. If that
response is lost after Stalwart already applied the create (crash, dropped
connection), the plaintext is gone for good — same as any real app-password
UX. `provision_website_submission_credential.py` detects this state
(a credential with the expected description exists remotely, but nothing
is recorded in `/root/.stalwart-service-credentials`) and exits non-zero
with a clear message instead of silently reporting a no-op. Recovery is
manual: destroy the orphaned credential via `x:AppPassword/set`
(`{"accountId": "<info@'s id>", "destroy": ["<credential id from
x:AppPassword/get>"]}`) and re-run the script for a fresh one.

## Blog submission credential

`61-provision-blog-submission-credential.sh` runs the same
`provision_website_submission_credential.py` as `60-...sh` above, with
`SEND_AS_LOCAL=blog`, `CREDENTIAL_LABEL=blog-ghost-smtp` and
`APP_PASSWORD_DESCRIPTION=blog-ghost-transactional-submission` instead of
the website's defaults. Everything in "Website submission credential" above
— the app-password mechanism, why it's a credential on an existing account
rather than a new one, `mustMatchSender`, the IMAP-disable scope, the
idempotency key, and the orphaned-credential recovery path — applies
identically, substituting `blog@branchleft.co.uk` for `info@branchleft.co.uk`
throughout. `50-provision-mailboxes.sh` must have already created the
`blog@` account (it runs first in `run-all.sh`) or this script's account
lookup fails with a clear "expected provision_mailboxes.py to have already
created it" error.

This credential is what the blog (Ghost) authenticates with to
send transactional mail as `blog@branchleft.co.uk` over SMTP AUTH on 587 —
Stalwart's default `mustMatchSender` requires the authenticated account to
match `MAIL FROM`, hence a real account rather than a bare alias. Retrieved
the same way as the website's credential (see "Retrieving the credential"
above), substituting the label.

## Nextcloud submission credential

`66-provision-nextcloud-submission-credential.sh` runs the same
`provision_website_submission_credential.py` as `60-...sh` above, with
`SEND_AS_LOCAL=noreply`, `CREDENTIAL_LABEL=nextcloud-smtp` and
`APP_PASSWORD_DESCRIPTION=nextcloud-transactional-submission` instead of
the website's defaults. Everything in "Website submission credential" above
applies identically, substituting `noreply@branchleft.co.uk` for
`info@branchleft.co.uk` throughout. `50-provision-mailboxes.sh` must have
already created the `noreply@` account or this script's account lookup fails
the same way `61`'s does for `blog@`.

This credential is what the self-hosted Nextcloud instance
(`hetzner/nextcloud1/`) authenticates with to send transactional mail —
password resets, notifications, Appointments booking confirmations — as
`noreply@branchleft.co.uk`. Unlike the website and blog, nothing legitimate
is ever expected to reply _to_ `noreply@`; it gets the same real storage and
copy-forward-to-`rob@` as every other role address regardless, because the
inbound side of a transactional-mail account is exactly where a delivery
failure shows up — a bounce or an NDR for a password-reset email that never
reached its recipient is worth seeing, the same reasoning `alerts@` documents
for its own inbound traffic. Retrieved the same way as the website's
credential (see "Retrieving the credential" above), substituting the label.

## Mailgun shim (bulk mail)

Puts the mailgun-shim (a separate service)
on mx1 behind its own TLS front, so Ghost can reach it
at `https://mx1.branchleft.co.uk:8443` for bulk mail, without touching
Stalwart's own listeners or ACME in any way. Three new artifacts under
`mail/provision/`:

- `shim-compose.yml` — a compose project separate from Stalwart's own
  (`docker-compose.yml`): the `mailgun-shim` service (host-loopback
  `127.0.0.1:8825`, matching Stalwart's own `127.0.0.1:8080` admin-port
  convention) and a `caddy` service terminating TLS on `8443`, publishing
  `80` for ACME HTTP-01 only. Never publishes `443`.
- `Caddyfile` — Caddy's site config: `https_port 8443` plus
  `disable_tlsalpn_challenge` on its ACME issuer, so this Caddy instance can
  structurally never attempt (let alone complete) a TLS-ALPN-01 handshake
  on any port, and never binds `443` at all.
- `62-provision-shim-submission-credential.sh` — a third invocation of
  `provision_website_submission_credential.py` (see "Website submission
  credential" above), send-as `blog@`, labelled `blog-shim-bulk-submission`
  — independently revocable from `61`'s transactional `blog-ghost-smtp`
  credential, so retiring or rotating the shim's bulk-mail path never
  touches transactional mail or vice versa. **Read by `render_shim_env.py`**
  for the image `shim-compose.yml` pins: that image delivers mail itself, and its `smtp-delivery` contract in
  `shim-env-contracts.json` renders this credential as `SMTP_PASS`. A later
  image whose outbound delivery is gone (`ghost-platform#238`) reads no SMTP variable, and would use the
  `drain` contract instead; the credential is then retained because
  authenticated SMTP submission to mx1 is the only way anything reaches this
  host (HLD §03), and something has to hold it once the mail collector exists.
- `63-deploy-mailgun-shim.sh` / `render_shim_env.py` — installs the compose
  file and Caddyfile, seeds `/var/lib/mailgun-shim/throttle.json` only if
  absent, renders `/etc/mailgun-shim/env` (mode 600) and brings the stack up.
  What the env holds depends on the image: `render_shim_env.py` reads the
  digest from the installed compose file and renders that digest's contract
  from `shim-env-contracts.json` (this directory travels to the host whole, so
  the table does too). For the pinned digest, the `smtp-delivery` contract:
  `PORT`, `SHIM_DB_PATH`, `SHIM_THROTTLE_PATH`, `SMTP_HOST`, `SMTP_PORT`,
  `SMTP_SECURE`, `SMTP_USER`, and `SMTP_PASS` read from `62`'s credential in
  `/root/.stalwart-service-credentials` (never printed, and this contract never
  writes that file). A digest the table does not list is **refused**: exit 1,
  naming the digest and the table, with `/etc/mailgun-shim/env` untouched, so
  bumping the image means adding its digest and contract to the table in the
  same change. The `drain` contract (`SHIM_DRAIN_TOKEN` authenticating
  `GET /drain` as a bearer token; generated on the host on first use and
  recorded under `shim-drain-token`, and `SHIM_DRAIN_OUTCOMES=true`, which
  registers `POST /drain/outcomes` for the collector's dropped-recipient report)
  has no digest yet; it applies once a drain image's digest is added to the
  table — see "Handing the drain token to the collector" below.

### Who can reach 8443

`mail/firewall.ts` accepts tcp/8443 from two sources only, each read from the
stack that names it and never typed:

- app1's own public IPv4, from the application hosts stack's `app1PublicIpv4`
  output (`branchLeft/ghost-platform`, `infra/hosts`). The caller is the blog's
  Ghost on app1, which has its own public interface and so reaches mx1 from its
  own address, not through edge1's NAT.
- edge1's public IPv4, from the estate stack's `edge1PublicIpv4` output. edge1
  runs the blackbox probe of this port and of the shim's certificate, and it is
  the NAT of the estate's private-only hosts, so this also admits them, the
  ops1 collector among them when it calls `GET /drain`.

IPv4 only: Ghost runs in Docker on IPv4 networks. Port 80 stays open to all for
ACME HTTP-01. Neither address is committed. If app1's primary IP changes, or
edge1 is rebuilt onto a new address (`hetzner/RUNBOOK-estate-project-move.md`),
re-apply the mail stack afterwards, or the blog's bulk mail, or the probe, is
refused until it is.

### ACME coexistence

Stalwart's ACME is TLS-ALPN-01 and owns port 443; Caddy's ACME is HTTP-01
and owns port 80; the Caddyfile's `https_port 8443` +
`disable_tlsalpn_challenge` make it impossible for Caddy to touch 443,
including on renewal.

`shim-compose.yml` backs this structurally, not just by convention: it
publishes only `80` and `8443` to the host, so even if Caddy's own
automatic-HTTPS logic ever considered port 443 internally, there is no
published mapping for it to reach the host network on. Verified against
Caddy's own documentation (not assumed from this brief) that `https_port`
is an internal-listener setting, not a client-facing one, and that
`disable_tlsalpn_challenge` is a real, documented subdirective of an
`acme` issuer block.

### Filling in the image digest

A new digest also needs its entry in `shim-env-contracts.json` (`digests`,
mapped to the contract that image reads), in the same commit:
`render_shim_env.py` refuses a digest the table does not list.

The mailgun-shim image (`ghcr.io/branchleft/mailgun-shim`) is built by the
shim's own repository and pinned in `shim-compose.yml` by digest. To change
the pin, edit the `image:` line in place and commit the result through the
normal PR flow, the same as any other change to `mail/`.
`63-deploy-mailgun-shim.sh` refuses to run — loudly, before touching
anything — while the installed copy of `shim-compose.yml` has an
`image:` line whose digest reads as a placeholder. The guard only ever looks
at `image:` lines:

```bash
if grep -qE '^\s*image:.*PLACEHOLDER' "$DEST_COMPOSE"; then
    echo "63-deploy-mailgun-shim: $DEST_COMPOSE has an image line with an unfilled PLACEHOLDER digest -- fill it in before deploying (see mail/RUNBOOK-mx1-provision.md's 'Mailgun shim' section)" >&2
    exit 1
fi
```

The `caddy` image is pinned to a real digest, resolved against the registry
API — see `shim-compose.yml`'s own header comment for how. The same guard
covers it, in case a future edit reverts that pin to a placeholder.

### Deploy / upgrade procedure

Re-running `63-deploy-mailgun-shim.sh` is the whole procedure, for a first
deploy and for every later change (a new compose file, a new Caddyfile, a
rotated credential via a fresh `62` run, or a new shim image digest):

```bash
scp -i ~/.ssh/id_ed25519_hetzner -r mail/provision/. root@mx1.branchleft.co.uk:/root/mail-provision
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'find /root/mail-provision -type d -name __pycache__ -prune -exec rm -rf {} + && chmod +x /root/mail-provision/*.sh /root/mail-provision/*.py && /root/mail-provision/62-provision-shim-submission-credential.sh && /root/mail-provision/63-deploy-mailgun-shim.sh'
```

### Idempotence

Safe to run twice in a row, by construction, not just by convention:

- Installing `shim-compose.yml`/`Caddyfile` to `/etc/mailgun-shim/` is a
  byte-compare-then-copy (identical pattern to `30-deploy-stalwart.sh`) —
  a re-run with no source changes copies nothing.
- `/var/lib/mailgun-shim/throttle.json` is seeded only if absent. Once it
  exists, `63-deploy-mailgun-shim.sh` never writes it again — an
  operator's own throttle tuning (see "Throttle tuning" below) survives
  every future re-run.
- `/etc/mailgun-shim/env` is re-rendered from `62`'s recorded credential on
  every run, atomically (a temp file in the same directory, then
  `os.replace`) — a crash or disk-full mid-write can never leave a
  truncated env file behind, and re-rendering the same credential always
  produces byte-identical output.
- `docker compose -p mailgun-shim -f shim-compose.yml up -d --wait` is
  itself a no-op once the running containers already match the compose
  file — the same property `30-deploy-stalwart.sh` relies on for
  Stalwart's own compose file.

### Tenant registration

The shim tracks registered sending tenants itself. Register the blog:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'docker compose -p mailgun-shim -f /etc/mailgun-shim/shim-compose.yml exec mailgun-shim node dist/cli.js register blog.branchleft.co.uk'
```

This prints an API key exactly once. Where it goes next (Ghost's own
config, a secret store) is the platform owner's call — it never belongs in
this repo, a PR, or a chat transcript.

### Handing the drain token to the collector — owner action, once #1239 exists

**This section applies once a drain image's digest is added to
`shim-env-contracts.json`.** A digest listed as `smtp-delivery` reads no drain token, so
`render_shim_env.py` renders none for it, and generates and records nothing
under `shim-drain-token`. Once a drain digest is pinned and listed,
`render_shim_env.py` generates `SHIM_DRAIN_TOKEN` on mx1 itself (on the first
`63-deploy-mailgun-shim.sh` run with that digest) and records it in
`/root/.stalwart-service-credentials` under the `shim-drain-token` label —
the same file `62`'s credential lives in, never printed by either script.
The mail collector, once built and deployed to
`ops1`, needs this exact value to authenticate its `GET /drain` calls
(`Authorization: Bearer <token>`, per `config.ts`'s `requireDrainToken`).
Nothing here copies it there automatically — moving a live secret between
two hosts is this file's own never-list, unchanged by this PR.

1. **Read it, without printing it, on mx1** (`root@mx1.branchleft.co.uk`, the
   `id_ed25519_hetzner` key):
   ```
   ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk \
     "sed -n 's/^shim-drain-token://p' /root/.stalwart-service-credentials"
   ```
   Copy the single line of output directly into the next step's prompt —
   never paste it into a file, an issue, a PR or a chat transcript.
2. **Set it as `ops1`'s own copy**, wherever the collector's deploy reads its
   environment from (its own `env` file or systemd unit, the same pattern
   `/etc/mailgun-shim/env` uses on mx1) — read it into the shell rather than
   typing a placeholder:
   ```
   printf 'SHIM_DRAIN_TOKEN (from mx1, step 1 above): '; read -rs SHIM_DRAIN_TOKEN; echo
   ```
   then write it into the collector's own env file at mode 600, the same
   discipline `write_env_file_atomic` uses here.
3. **What becomes true:** the collector on `ops1` can authenticate
   `GET https://mx1.branchleft.co.uk:8443/drain`; nothing on mx1 changes, and
   rotating the token later means overwriting `shim-drain-token`'s line in
   `/root/.stalwart-service-credentials` and re-running this same handover.

### Throttle tuning

Edit `/var/lib/mailgun-shim/throttle.json` directly on the box; no restart
needed (the shim reads it live, per the image's own contract):

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'vi /var/lib/mailgun-shim/throttle.json'
```

### Log access

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'docker compose -p mailgun-shim -f /etc/mailgun-shim/shim-compose.yml logs -f mailgun-shim'
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'docker compose -p mailgun-shim -f /etc/mailgun-shim/shim-compose.yml logs -f caddy'
```

### Backup

No dedicated backup job for the shim's own SQLite state
(`/var/lib/mailgun-shim/shim.db`) — deliberately deferred, not an
oversight. Coverage today is the WAL-mode SQLite file itself (crash-safe on
its own) plus Hetzner's existing server-level backups for mx1 (already
enabled, see `mx1`'s `backups: true` in `server.ts`); the shim's own
send path is at-least-once, so a snapshot restore that loses a few
in-flight seconds of queue state is tolerated by design, not a correctness
gap. A dedicated `sqlite3 .backup` cron is a reasonable follow-up if
retention needs ever exceed what the server-level snapshot cadence gives —
not built here.

### Owner-execution sequence

In order:

1. Run the deploy procedure above (`62` then `63`).
2. Run the tenant registration command above and hand the printed API key to
   wherever the sending application reads it from.

## Alerting submission credential

`64-provision-alerting-submission-credential.sh` runs the same
`provision_website_submission_credential.py` as the website, blog and shim
steps, parameterised for Alertmanager:

| Variable                   | Value                    |
| -------------------------- | ------------------------ |
| `SEND_AS_LOCAL`            | `alerts`                 |
| `CREDENTIAL_LABEL`         | `alerting-submission`    |
| `APP_PASSWORD_DESCRIPTION` | `monitoring-alert-relay` |

**The username is the full address, `alerts@branchleft.co.uk`** — not the local
part. Stalwart's `must_match_sender` restriction rejects a submission whose
authenticated identity does not match the `From:`, and
`hetzner/monitoring/render.ts` renders `smtp_from: 'alerts@branchleft.co.uk'`,
so `alerts` alone fails every send. The secret is written to
`/root/.stalwart-service-credentials` under the `alerting-submission` label; the
"If the create response is lost" recovery above applies to it unchanged.

It is in `run-all.sh` ahead of `63-deploy-mailgun-shim.sh` rather than after
it, despite the numbering — see the comment at the top of `run-all.sh`.

### Live validation

The other submission credentials each have one, and this one needs it more:
**nothing else detects a broken alert path.** Alertmanager's Watchdog goes to a
`webhook_configs` receiver (Healthchecks.io), not to `email_configs`, so a
credential that cannot authenticate leaves every health signal green — the
heartbeat keeps pinging, `docker ps` is clean, and no alert email is ever
delivered.

`hetzner/RUNBOOK-monitoring.md` §12's first proof is that validation: trigger a
real alert and confirm it arrives at `ALERT_RECIPIENT_EMAIL`. Alertmanager's
API reporting a notification as dispatched does not prove delivery, and neither
does this script exiting 0.

## Portal support submission credential

`69-provision-portal-submission-credential.py` is the `portal` row of the
`mail_reconcilers` mint table (`ansible/roles/mail_reconcilers`). It runs the
same `provision_website_submission_credential.py` as `60-...sh`, with
`SEND_AS_LOCAL=sales`, `CREDENTIAL_LABEL=portal-support-smtp` and
`APP_PASSWORD_DESCRIPTION=portal-support-transactional-submission`. It is the
Professional enquiry mail of the tenant portal on ops1: the portal sends as
`sales@branchleft.co.uk` to the same mailbox, which the owner replies from.
Everything in "Website submission credential" applies, substituting
`sales@branchleft.co.uk` for `info@branchleft.co.uk`. The program is not in
`run-all.sh`; the role's mint step is the only route to it.

The credential reaches the portal only through the owner's secret store on
ops1 (`host_inputs`, key `control_plane_portal_support_smtp_password`), never a
repository. Mint and record it with the owner's steps:

1. Request the `mint` step with credential `portal` through the host's step
   allow-list, as "Step requests" in `ansible/roles/pull_trigger/README.md`
   describes. The role's guard runs it once, and the value is recorded in
   `/root/.stalwart-service-credentials` under `portal-support-smtp`, and is
   printed to nothing.

2. Copy the value into the secret store without printing it. The pipe puts the
   value on the workstation clipboard only, and the store entry is the one named
   in the PR body:

       ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk "sed -n 's/^portal-support-smtp://p' /root/.stalwart-service-credentials" | pbcopy

If step 1 reports an orphaned credential (see "If the create response is lost"
above), the secret is gone; destroy that credential and mint again.

## Wedding site submission credential

`71-provision-wedding-submission-credential.py` is the `wedding` row of the same mint table, with
`MAIL_DOMAIN=robertandadele2026.co.uk`, `SEND_AS_LOCAL=info`, `CREDENTIAL_LABEL=wedding-website-smtp`
and `APP_PASSWORD_DESCRIPTION=wedding-website-transactional-submission`. The wedding site's login
gate on app1 sends its sign-in links with it. The domain and the mailbox must exist first: the order
is in `hetzner/RUNBOOK-wedding-website.md`, Part 2.

## DNSBL blocklist monitoring

A listed IP silently kills deliverability for everyone sending through this
host, and this is the check that catches it instead of waiting for a
complaint. `check_dnsbl_blocklist.py` resolves the mail host's own address and
queries it against four DNSBLs every hour via `/etc/cron.d/dnsbl-check`
(installed idempotently by `70-schedule-dnsbl-check.sh`, part of
`run-all.sh`):

| List                            | Zone                     |
| ------------------------------- | ------------------------ |
| Spamhaus ZEN                    | `zen.spamhaus.org`       |
| Barracuda Reputation Block List | `b.barracudacentral.org` |
| SpamCop Blocking List           | `bl.spamcop.net`         |
| UCEPROTECT Level 1              | `dnsbl-1.uceprotect.net` |

### Query mechanics, verified per-list rather than assumed identical

Every list above uses the same reversed-octet query — `<reversed IP>.<zone>`,
answered either NXDOMAIN (not listed) or one or more A records in
`127.0.0.0/8` (listed; the exact last octet encodes the sub-list/reason and
differs per list — e.g. Spamhaus's `127.0.0.2`/`.4`/`.10` mean SBL/XBL/PBL
respectively — the script logs the raw codes but doesn't need to interpret
them further). Confirmed against each list's own documentation, not assumed
from one list to the next, and then checked live:

```console
$ dig +short A 2.0.0.127.zen.spamhaus.org        # industry-standard "always listed" test address
127.0.0.2
127.0.0.10
127.0.0.4
$ dig +short A 1.1.1.1.zen.spamhaus.org           # well-known clean IP
                                                    # (empty = NXDOMAIN = not listed)
$ dig +short A <mail host's IP, reversed>.zen.spamhaus.org
                                                    # (empty = not listed)
```

Same pattern (test address listed, `1.1.1.1` and the mail host's own address
clean) confirmed live for Barracuda, SpamCop and UCEPROTECT Level 1.

**Spamhaus also documents a distinct error range**, `127.255.255.0/24`,
that is a _query_ error (e.g. "this resolver is a public/open one and is
blocked" — Spamhaus's free DNSBL access is conditioned on queries coming
from a mail server's own resolver, not a shared public one like Google or
Cloudflare DNS) — not a reputation signal, and must never be read as one.
`check_dnsbl_blocklist.py` checks for this prefix before treating any
address as a listing, applied to every zone defensively since no other list
in this set is documented to use that range for a real listing.

**That guard does fire on ZEN specifically** — the sentinel and the target
both come back `127.255.255.254` when queried through the host provider's
default resolvers, and identically through `8.8.8.8` and `1.1.1.1`. All
three are shared resolvers carrying far more DNSBL traffic than Spamhaus's
free tier allows from one source, so ZEN reports inconclusive every hour
rather than clean: correct behaviour from the check, but no signal from the
single most important list in the set. "Local recursive resolver" below is
the fix.

**A list whose zone has lost its DNS delegation answers NXDOMAIN to every
query, including the industry-standard test address.** Without a guard, a
naive "NXDOMAIN means not listed" check would report such a list as
permanently clean while providing zero actual signal. The self-test below is
what catches this, for any list in this set.

### The self-test: why "not listed" is only trusted after the zone proves it's answering

Before trusting a "not listed" result for the real target IP, every run
first queries each zone for the industry-standard always-listed test
address (`127.0.0.2`). If
that sentinel query doesn't come back listed, the zone isn't providing a
real signal right now — dead, unreachable, or rate-limiting
this host — and that list's result for this run is reported
**inconclusive**, not folded into "clean". This is the concrete answer to
"a check that always reports clean regardless of input is worse than no
check": the self-test runs on a live target every hour, not just once at
review time, so a zone that goes dark later is caught.

### Local recursive resolver

`65-install-local-resolver.sh` installs `unbound` on mx1, listening on
`127.0.0.1` and `::1` only, and `check_dnsbl_blocklist.py` addresses it
explicitly (`DNSBL_RESOLVER_ADDRESS`, default `127.0.0.1`) instead of going
through the system resolver.

**No forwarders — that is the whole point.** Forwarding to any shared
resolver, the host provider's or a public one, puts the query back on an
address Spamhaus rate-limits, which is the failure being fixed. unbound
recurses from the root servers itself, so queries reach Spamhaus from the mail
host's own address, whose DNSBL volume is a handful of queries an hour. Anyone editing
`/etc/unbound/unbound.conf.d/10-branchleft-local-recursive.conf` should
treat "add a forwarder" as reverting this change.

**`/etc/resolv.conf` is deliberately untouched.** Everything else on the box
— Stalwart, Docker, apt, ACME — keeps resolving exactly as it did, so the
blast radius of this change is the DNSBL check and nothing else. Debian's
`unbound` package ships `unbound-resolvconf.service`, which would repoint
the whole box at unbound on install; the script masks that unit _before_
installing and verifies `/etc/resolv.conf` is byte-identical afterwards,
failing loudly if it is not.

Moving the system resolver over to unbound later is a reasonable follow-up —
it would give the whole box DNSSEC validation and a warm cache — but it is a
separate change with a separate blast radius (a broken unbound would then
take mail delivery with it, not just the hourly check), and it should be
made deliberately rather than as a side effect of this one.

If unbound is stopped, broken, or has no path to the root servers, every
lookup fails, the per-zone self-test fails with it, and the run reports
**inconclusive** for every list. It cannot produce a false "clean".

Port 53 is not exposed: the listeners are loopback-only, and `mail/firewall.ts`
was not touched by this change.

```bash
# Is the resolver up, and does recursion work?
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'systemctl is-active unbound && dig +short @127.0.0.1 A deb.debian.org'

# Does Spamhaus answer this host for real? The industry-standard test point
# must come back in the 127.0.0.2 range, NOT 127.255.255.254:
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'dig +short @127.0.0.1 A 2.0.0.127.zen.spamhaus.org'
```

### Alerting

mx1 has no alerting channel of its own (no cron, systemd timer, or
scheduling pattern existed in `shared-infra` before this check, so there was
no convention to reuse for either the schedule or the alert path). The
mechanism is layered; in order of what each layer costs to build and run:

- **Log level is the signal.** A routine "still clean" run logs one `INFO`
  line. Anything needing attention — a new or ongoing listing, or an
  inconclusive check (lookup failure or a zone that failed its self-test) —
  logs at `ERROR`, one line per finding. The two are never mixed into the
  same level, so `journalctl -t dnsbl-check -p err` on mx1 is a direct
  answer to "does anything need attention", not something a human has to
  parse out of routine noise.
- **journald**, because it's already the logging fabric this box relies on
  for everything else operational (`fail2ban`'s own jail backend is
  `systemd`; `unattended-upgrades` and `fail2ban` are both `systemctl`-managed
  services whose status is read the same way) — reusing it needed no new
  infrastructure, no new credential, and no recurring spend. The script logs
  via Python's stdlib `logging.handlers.SysLogHandler(address="/dev/log")`,
  which Debian's journald accepts as a standard syslog socket. If `/dev/log`
  isn't reachable (confirmed live during development on a non-Linux
  machine — the fallback path is exercised, not just theoretical) it falls
  back to stderr, which cron's own redirect (below) still captures.
- **A cron-redirected log file as a backstop**, `/var/log/dnsbl-check.cron.log`,
  for the case where something goes wrong before the script's own logger is
  even configured (e.g. a Python import failure) — journald would never see
  that at all otherwise. No rotation is configured; expected volume is a
  handful of lines a month at most (one line per run only when something's
  actionable), revisit if that assumption turns out wrong.
- **Forwarding to a Healthchecks.io check.** Every run also reports to a
  dedicated Healthchecks.io check, which notifies the owner on a finding and
  also when the hourly pings stop arriving. It is the one new external
  dependency here, on the free tier the estate already uses, and it is
  described under "Forwarding findings to Healthchecks.io" below. Cron's
  own local mail (`MAILTO`) was considered and rejected: it would mean
  touching mx1's actual mail-serving config, and it would send the alert
  through the very host whose reputation is the problem.

**journald stays the backstop.** The log lines above are unchanged and are
still written first; the forwarder runs after them and cannot change the
exit code or skip the state save, so a Healthchecks.io outage or a mistyped
URL costs the push, never the record.

**Why not Prometheus.** There is no path for a custom metric from mx1 into
Prometheus today, and building one needs an exporter and a firewall change.
Any alert it raised would also be routed as email through the host whose
reputation is the problem, where a ping to Healthchecks.io leaves mx1
directly over HTTPS and notifies from outside it.

### Forwarding findings to Healthchecks.io

Until steps 3 and 4 below are done, the
script logs one `ERROR` line per run (`alert forwarding is not
configured`), which `journalctl -t dnsbl-check -p err` shows, on purpose:
an unwired alert path must look loud, not quiet.

**A dead list makes every run a finding.** A list whose sentinel query fails
reports `CHECK INCONCLUSIVE: <list>`, which is a finding, so every run exits 1
and sends `/fail`; the check then goes Down and stays Down, and a real listing
would be indistinguishable from that standing state. Whether to drop such a
list, or to treat a dead list differently from a listing, is the platform
owner's decision.

How it works:

- **What is sent.** A clean run pings the check's URL. A run with any
  listing, or any inconclusive result, or a crash, pings the same URL with
  `/fail` appended and the finding lines (and the summary line, which names
  mx1's public address) as a plain-text body, cut to 10 kB. A listing that
  persists sends `/fail` again every hour; that is intended.
- **Where the URL comes from.** The URL is a credential: it identifies and
  authorises the check. The script reads it from `DNSBL_PING_URL`, and if
  that is unset from the `KEY=VALUE` file named by `DNSBL_ENV_FILE`
  (default `/etc/branchleft/dnsbl-check.conf`). Cron sets no environment, so
  on mx1 the file is what is used; the script reads it itself and nothing
  sources it. Only an `https://` URL with a host is accepted. The file is
  refused unless it is a regular file, owned by the user running the script,
  with no group or other permissions and no more than 4096 bytes, and it is
  never followed through a symlink. A refusal is logged by reason only.
- **The URL never reaches a log.** A failed ping logs
  `alert forwarding failed (<reason>)` at `ERROR`, where the reason is an
  HTTP status or an exception class name. Healthchecks.io answers `200` with
  `OK (not found)` to a URL naming no check and `OK (rate limited)` to a ping
  it ignored, so any answer other than a plain `OK` is also logged as a
  failure.
- **The check result is independent.** The ping is sent after the findings
  are logged and the state is saved. Whatever happens to it, the exit code
  is what it would have been without it: 1 on findings, 0 on clean.
- **Bounds.** One attempt, no retry, no redirect followed, proxy
  environment variables ignored, 10 seconds per network operation. The DNS
  lookup of the ping host is not bounded by that, which is acceptable: the
  next run is an hour away and the check's grace time is 90 minutes.
- **What does not ping.** `--status` queries nothing and pings nothing. A
  manual bare run (see "Checking current status manually") does ping, the
  same as the hourly one.

The steps below are for the platform owner. Each says what becomes true when
it succeeds.

1. **Create the Healthchecks.io check.** In the Healthchecks.io account the
   estate already uses, add one new check named for the mx1 DNSBL check. Set
   the schedule to a period of 1 hour and a grace time of 90 minutes, so one
   late cron tick does not alert and a missing hour does. On its
   Integrations tab, tick the same notification channel or channels the
   existing mail-host check (the one `MAILHOST_PING_URL` points at) uses. If
   the account asks you to upgrade or pay for this, stop: that is a spend
   decision. **What becomes true:** the check exists, shows as New, and
   notifies the same people as the mail-host check. A New check does not
   alert until its first ping arrives.
2. **Read the ping URL into the shell.** Copy the new check's ping URL from
   its page and read it without echoing it; never type it on a command line.

   ```bash
   # Prompts silently; paste the check's ping URL and press Enter.
   read -rs DNSBL_PING_URL && export DNSBL_PING_URL
   ```

   **What becomes true:** the URL is in this shell's environment only, not
   in history or on screen.

3. **Install it on mx1 as a root-only file.** The URL travels on stdin, so it
   is on no command line and in no process list (`printf` is a shell
   builtin). The remote side refuses to overwrite an existing file, creates
   `/etc/branchleft` as mode 0700 only if it is absent, and writes the file
   as mode 0600.

   ```bash
   # Pipe the URL to mx1 on stdin and write it root-only; prints the file's mode and its key name only.
   printf 'DNSBL_PING_URL=%s\n' "$DNSBL_PING_URL" |
     ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk '
       test ! -e /etc/branchleft/dnsbl-check.conf || { echo "FAILED: dnsbl-check.conf exists; not overwriting it" >&2; exit 1; }
       test -d /etc/branchleft || install -d -m 0700 -o root -g root /etc/branchleft &&
       umask 077 &&
       cat > /etc/branchleft/dnsbl-check.conf &&
       chmod 0600 /etc/branchleft/dnsbl-check.conf &&
       stat -c "%a %U:%G" /etc/branchleft/dnsbl-check.conf &&
       cut -d= -f1 /etc/branchleft/dnsbl-check.conf'
   unset DNSBL_PING_URL
   ```

   Expect `600 root:root` then `DNSBL_PING_URL`. Anything else: stop and read
   the error; do not print the file. To replace the URL later, remove the
   file on mx1 first (the guard will not overwrite it) and repeat steps 2
   and 3. **What becomes true:** the credential is on mx1 where the script
   looks for it, readable by root only. Nothing reads it yet.

4. **Copy the updated script to mx1.** Use the delivery command already
   documented under "What the scripts do" above: the first line of its "Run
   the whole set" block, the one that copies `mail/provision/.` to
   `/root/mail-provision`, run from the repository root of the merged
   change. Do not run the `ssh` line after it, which would run the whole
   provisioning set, and keep the trailing `/.` on the source as that
   section explains. The cron entry already runs
   `/root/mail-provision/check_dnsbl_blocklist.py`, so nothing else changes.
   Then confirm the new code is on mx1:

   ```bash
   # Counts the forwarder's entry points in the copy on mx1; expect a number above 0.
   ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'grep -c forward_run_report /root/mail-provision/check_dnsbl_blocklist.py'
   ```

   **What becomes true:** the next `:05` cron run reports to the check, and
   the first ping turns it from New to Up (or Down, if that run has
   findings, including an inconclusive list). Doing step 4 before step 3 makes the
   hourly run log the `not configured` error in the meantime.

5. **Fire drill.** Run the script once on mx1 against the always-listed test
   address the script itself uses as its self-test sentinel, with the state
   file pointed at a throwaway path so the real state file is untouched:

   ```bash
   # Fire drill: target the always-listed test address, throwaway state file, then print the exit code and remove it.
   ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'DNSBL_TARGET_IP=127.0.0.2 DNSBL_STATE_PATH=/run/dnsbl-drill-state.json python3 /root/mail-provision/check_dnsbl_blocklist.py; echo "exit=$?"; rm -f /run/dnsbl-drill-state.json'
   ```

   Expect `exit=1` and `NEW LISTING` lines at `ERROR` (a list that does not
   answer shows `CHECK INCONCLUSIVE` instead). In
   Healthchecks.io the check goes Down, its log holds those lines, and a
   notification arrives on the channel or channels from step 1.
   If no notification arrives, the wiring is not working: look at the check's
   Integrations tab before trusting it. **What becomes true:** the whole path
   (script, URL file, Healthchecks.io, notification) is proven end to end.
   The drill's `ERROR` lines also appear in the journal (see "Checking
   current status manually"); they are the drill, not a real listing.

6. **Confirm recovery.** After the next real hourly run, or after one run
   with no overrides, the check should go Up again:

   ```bash
   # Force a fresh live check with no overrides; it pings the check like the hourly run.
   ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/check_dnsbl_blocklist.py; echo "exit=$?"'
   ```

   Expect `exit=0` and the check Up. While any list still reports
   a finding, the run exits 1 and the check stays Down: that is the dead-list
   question above, not a fault in the wiring, and then step 5's Down
   state with its log lines is the proof of the mechanism. **What becomes
   true:** a clean run clears the Down state, so a later Down means a new
   finding or a missed hour.

### Checking current status manually

```bash
# Read the last recorded state without querying DNS again:
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/check_dnsbl_blocklist.py --status'

# Force a fresh live check right now:
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/check_dnsbl_blocklist.py'

# Anything the automated hourly run has flagged as needing attention:
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'journalctl -t dnsbl-check -p err -b'
```

`--status` reads `/root/.dnsbl-check-state.json` (not secret — just the last
verdict per list) without touching the network and pings nothing; the bare
invocation always performs a live check, pings the Healthchecks.io check, and
exits non-zero if anything needs attention, the same way the hourly cron run
does.

### If a listing is found

This script deliberately does not attempt to guess or summarize each list's
delisting process — those are list-specific, change without notice, and
delisting is a human escalation rather than an automated one — the requests
typically need a human-submitted form, sometimes region- or
account-specific. Each alert
line names the list and links directly to that list's own current process,
also collected here for convenience:

| List                            | Start here                                             |
| ------------------------------- | ------------------------------------------------------ |
| Spamhaus ZEN                    | <https://check.spamhaus.org/>                          |
| Barracuda Reputation Block List | <https://www.barracudacentral.org/rbl/removal-request> |
| SpamCop Blocking List           | <https://www.spamcop.net/bl.shtml>                     |
| UCEPROTECT Level 1              | <http://www.uceprotect.net/en/rblcheck.php>            |

## Secrets: what is secret, and where it lives

**Nothing secret is in this repository, and nothing here ever prints one.**
Every secret this platform uses is generated on the host — by Stalwart itself
for the admin password and the DKIM keys, by `provision_mailboxes.py` for the
mailbox passwords, by Stalwart again for each submission-only app password —
and written to a root-only file whose path is a constant in the script that
writes it. Read those constants rather than a second list here, which is the
kind of index that goes stale and then gets trusted.

Wiping `/opt/stalwart`'s volumes regenerates all of them with new random
values, and **invalidates the DKIM records published in DNS**. Delete the
recorded-credential files first, so each script re-detects a fresh server
rather than trying stale credentials against one that no longer recognises
them.

### Rotating the admin credential

Use `mail/provision/rotate_admin_credential.py` any time the credential in
`/root/.stalwart-admin-credentials` needs rotating — suspected exposure
(e.g. it ended up somewhere it shouldn't have, such as pasted into a
review transcript), routine hygiene, or a handover:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/rotate_admin_credential.py'
```

It generates a new secret on-box, applies it via
`x:AccountPassword/set` (the current secret is required even for an
already-authenticated admin changing their own password — Stalwart
returns a `forbidden` response otherwise, not a silent no-op), verifies
the new credential authenticates _and_ the old one no longer does, and
only then overwrites the credentials file (mode `600`). If verification
fails for any reason, the file is left untouched rather than pointing at
a credential nobody has — the script reports `FAILED` with the reason
and makes no destructive change.

The new secret is staged to `/root/.stalwart-admin-credentials.pending`
(mode `600`) before the server is asked to change it, so a crash or a
dropped connection after the server has changed its password cannot
strand the new secret in memory. The staged file is removed only after
the credentials file is written. On the next run:

- If the staged secret authenticates, the script reports
  `RECOVERED: staged credential was live, promoted into ...` and exits
  `0`. No second rotation happens. This is the expected outcome after an
  interrupted run.
- If the staged secret does not authenticate, the rotation never
  applied: the script discards it and rotates normally.
- If a probe gets no answer (timeout, reset), the script reports
  `FAILED` and keeps `.pending` in place. Do not delete it by hand; it may
  be the only copy of the live secret. Re-run once the server answers.

**Never paste any part of either credential anywhere** — including into
this file, a PR, a chat transcript, or a terminal recording. The script's
own output is a single status line by design, precisely so a routine
rotation never has anything worth redacting. Not run by `run-all.sh`:
rotation is a deliberate one-off action taken when needed, not a state to
continuously reconcile towards.

## How to SSH-tunnel to the admin interface

Port 8080 (webadmin + the JMAP management API `configure_stalwart.py` uses)
is published as `127.0.0.1:8080:8080` in `docker-compose.yml` — Docker's
own port-publish restriction, not an application-level bind. (An earlier
version of this deployment also tried binding _Stalwart's own_ listener to
`127.0.0.1` for defense in depth; that broke it outright — Docker's
port-forwarding for a published container port connects to the container's
bridge-network address, not its loopback, so an app bound to `127.0.0.1`
inside the container becomes unreachable from the very port-publish
mechanism meant to expose it. Docker's host-side restriction is the single,
sufficient control point here.)

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -L 18080:127.0.0.1:8080 root@mx1.branchleft.co.uk
# then, on the host:
curl -u "$(cat <the admin credentials file>)" http://127.0.0.1:18080/api/account
```

Confirm from an outside machine — not the host, not tunnelled — that `nc -zv
-w3 <mail-host> 8080` times out. The Docker-level restriction holds
independently of whatever the firewall allows, and 8080 is deliberately never
in `mail/firewall.ts`'s rule set at all.

## Hardening: what's active and how it was checked

| Control                                | How it's enforced                                                                                                                                   | Executed check                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SSH key-only                           | `00-harden-ssh.sh`'s drop-in                                                                                                                        | `sshd -T` shows `passwordauthentication no`, `permitrootlogin without-password`                                                                                                                                                                                                                                                                                                          |
| Unattended security upgrades           | `unattended-upgrades` package + this repo's `20auto-upgrades`                                                                                       | `systemctl is-active unattended-upgrades` → `active`; `systemctl is-enabled` → `enabled`                                                                                                                                                                                                                                                                                                 |
| Brute-force protection, SSH            | `fail2ban`, jail defined in this repo's `jail.local`                                                                                                | `fail2ban-client status sshd` — real bans already recorded against internet background-noise scanning of port 22                                                                                                                                                                                                                                                                         |
| Brute-force protection, mail protocols | Stalwart's own built-in auto-ban (documented default: 100 auth failures/day before a ban, scoped per-IP, covering SMTP/IMAP/JMAP/ManageSieve alike) | **Not independently load-tested** — relying on Stalwart's documented default rather than an executed brute-force attempt against production infrastructure. `fail2ban` is not asked to also cover these protocols because it has no filter for Stalwart's structured log format out of the box; writing one is a reasonable follow-up if the built-in mechanism ever proves insufficient |

Two mechanisms split by what each is actually built to parse, not
redundancy — fail2ban already had a working `sshd` filter before this
work started; Stalwart's own auto-ban already covers its own protocols
without needing one written for it.

### Scan-ban: expect it to fire on verification traffic from an unlisted address

Stalwart's ban-rate policy on the `Security` singleton is now managed by
`configure_stalwart.py` (`SECURITY_TARGET`, `ALLOWED_IPS`), reconciled on
every run the same as the listeners and ACME provider. Two problems drove
this: the scan heuristic misfired on an ordinary mail client — a bare
`openssl s_client` connect that never sends a protocol command can be
enough to trip `security.scan-ban` with `reason = "portScanning"` —
confirmed live, more than once, while verifying the ACME setup from an
outside machine; and every `*BanPeriod` field defaults to unset, where
**unset means the ban never expires**, so the same false positive that
misfires once blocks that address permanently.

The managed posture:

- **`scanBanRate` is disabled outright** (set to `null`), rather than
  tuned. There is no threshold known to reliably separate a real scan
  from an ordinary client's connection pattern — the false positive above
  wasn't an aggressive scan, it was a single TLS handshake.
- **Every other ban category's rate** (`auth`, `abuse`, `loiter`) is left
  unmanaged, at whatever the server already has. The vendor's documented
  defaults are prose, not something verifiable against the pinned schema,
  and writing an unverified threshold onto a live ban control is the exact
  failure this reconciles — get it wrong and the first live run either
  locks users out after very few failures or effectively disables the
  category. Only each category's `*BanPeriod` is managed, explicitly set
  to one day. A ban still happens, under whatever rate is actually
  running; it just always expires.
- **`scanBanPeriod` is still set to one day even though `scanBanRate` is
  disabled.** `scanBanPaths` — a separate, unmanaged map of HTTP paths
  that Stalwart documents as banning on the first matching request — is
  real protection for the admin interface behind the 421 rule (see "The
  ACME decision" above), and its current contents are unknown to this
  script, so it is left alone. Whether a null `scanBanRate` also disables
  a `scanBanPaths`-triggered ban isn't established from source. Setting
  the period is correct under either reading, and is what guarantees no
  ban from this category is ever permanent regardless of which path
  triggered it.
- **`AllowedIp` now allow-lists the monitoring host** (edge1,
  `46.225.95.167`) so its own probes are never auto-banned in the first
  place. This is additive only — `configure_stalwart.py` never destroys
  an `AllowedIp` entry it doesn't recognise, so one added by hand during
  an incident survives future runs. Every other address is still subject
  to the posture above: **verification traffic from any address not on
  this list can still trip a ban**, and now expires within a day instead
  of never, rather than pre-empting the ban entirely.

Check and clear an existing ban with
`mail/provision/list_and_clear_blocked_ips.py` — **by specific IP or
reason, not a blanket clear.** A real scanner can be blocked at the same
moment as a false positive, and this is not hypothetical: it has happened
here. An earlier version of this script cleared everything
unconditionally, which would have released the scanner too.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/list_and_clear_blocked_ips.py --list-only'
# prints one line per blocked IP, e.g.:
#   198.51.100.7    reason=portScanning    since=2026-08-11T22:50:18Z

ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/list_and_clear_blocked_ips.py --ip 198.51.100.7'
# clears only that IP and reloads the live block list (see below for why the
# reload step is necessary) -- repeat --ip for more than one address

ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/list_and_clear_blocked_ips.py --reason portScanning'
# clears every entry with that reason in one reviewed command -- the
# accumulated-false-positives case now that scanBanRate no longer runs;
# --ip and --reason may be combined (a union of both selectors)

# --all clears every blocked IP, including ones that aren't yours -- only use
# it if you've checked --list-only's output first and mean all of them.
```

Bare invocation (no `--list-only`, `--ip`, `--reason`, or `--all`) lists
and then refuses with a nonzero exit rather than guessing which mode was
intended.

Two things worth knowing about the mechanism itself, both confirmed from
source (`crates/registry/src/schema/structs.rs`'s `BlockedIp` object,
`Action::ReloadBlockedIps`):

- Destroying the `BlockedIp` registry object alone is **not** enough — the
  live block is enforced from an in-memory cache the registry write
  doesn't automatically refresh. `list_and_clear_blocked_ips.py` always
  follows the destroy with a `ReloadBlockedIps` action; doing this by hand
  via `x:BlockedIp/set` without the reload leaves the block in place.
- `BlockedIp` (an active ban) and `AllowedIp` (the pre-emptive list above)
  are separate registry objects — clearing a ban does not add the
  cleared address to the allow-list, and vice versa.

## Confirming the result

Run these after a provisioning round, against the actual host. Each is a read.

- **Idempotence.** Run `run-all.sh` twice from a clean slate (wiped
  `stalwart-etc`/`stalwart-data` volumes and the recorded admin credential).
  The first run completes bootstrap and reconciles the ACME provider,
  listeners, domain SANs, HTTP access control, tracer, ban-rate policy and
  allow-listed IPs; the second run's `40-configure-stalwart.sh` output is
  seven `no-op` lines and nothing else.
- **Listeners inside the container.** `docker exec stalwart cat /proc/net/tcp
/proc/net/tcp6`, filtered to `LISTEN`: expect 25, 443, 465, 587 and 993 on
  `[::]`, and 8080 on `127.0.0.1` only. No 995, no 4190.
- **Port 25** answers with the host's own ESMTP banner, both on-box against
  `127.0.0.1:25` and externally.
- **TLS.** `openssl s_client -connect <mail-host>:465 -servername <mail-host>`
  from a machine that is neither the host nor tunnelled into it: expect a
  Let's Encrypt certificate whose subject is the mail hostname and
  `Verify return code: 0 (ok)`.
- **DKIM.** Two active signing keys for the mail domain (an Ed25519 and an RSA
  selector), with the matching TXT records published and resolving.
- **The admin interface stays unreachable.** `nc -zv -w3 <mail-host> 8080`
  from outside times out, and `curl -k https://<mail-host>/` against 443
  returns `421 Misdirected Request` — the webadmin/JMAP app never executes for
  that request. See "The ACME decision" for why the block lives at the
  HTTP-request layer rather than on the listener.

A certificate's `notValidBefore` reading roughly an hour before the container
that requested it was created is expected, not a defect: Let's Encrypt
backdates it so clients with a slightly-behind clock do not reject a fresh
certificate. Compare the issuance-completion log line against the container's
`Created` time for the causally-correct ordering.

## DKIM records to publish

**Where the selector records live.** For a tenant on someone else's domain,
the design is a CNAME at that domain delegating to a platform-controlled zone,
so key rotation only ever touches the platform's own DNS and never needs the
tenant to act. For branchLeft's own domain the two are the same zone —
`branchleft.co.uk` is both the mail domain being signed and the zone the
platform controls directly — so there is no second party to decouple from and
the selector TXT records publish there without indirection. The
CNAME-delegation mechanism becomes load-bearing at the first tenant domain
the platform does not control.

Regenerate from the live instance via the admin API rather than copying values
from this runbook. DKIM keys are generated fresh by Stalwart on first boot
(see "How to re-run safely" below) — any static copy in this doc will
eventually drift and break domain-wide DKIM signing if used verbatim.

To retrieve the current DKIM records:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 <<EOFPYTHON
import json
import urllib.request
import base64

auth = open("/root/.stalwart-admin-credentials").read().strip()
body = json.dumps({
    "using": ["urn:ietf:params:jmap:core"],
    "methodCalls": [["x:Domain/get", {}, "0"]]
}).encode()

req = urllib.request.Request(
    "http://127.0.0.1:8080/jmap",
    data=body,
    headers={
        "Content-Type": "application/json",
        "Authorization": f"Basic {base64.b64encode(auth.encode()).decode()}"
    }
)

response = json.loads(urllib.request.urlopen(req).read())
domains = response["methodResponses"][0][1]["list"]
for domain in domains:
    if domain.get("name") == "branchleft.co.uk":
        print(json.dumps(domain, indent=2))
        break
else:
    print("Domain branchleft.co.uk not found. Here are all domains:", file=__import__("sys").stderr)
    for d in domains:
        print(json.dumps(d, indent=2), file=__import__("sys").stderr)
EOFPYTHON
'
```

The output is the domain object for `branchleft.co.uk`. Look for the `dnsZoneFile`
field — it contains the complete zone file including all DKIM selectors as TXT
records. Copy the two `_domainkey.branchleft.co.uk` TXT records from the zone
file and publish them at IONOS. If `dnsZoneFile` is not present in the output,
the field may have a different name — examine the full domain object and look
for a field containing DKIM records or zone data.

The RSA record's value is split across two quoted strings in a raw zone file
purely because of DNS's 255-byte string limit per TXT segment — most registrar
UIs, IONOS included, either handle that wrapping themselves or accept the value
as one field.

**Publishing these two records is safe to do now, independent of the
firewall or the next story** — DKIM signing needs no inbound port at all,
just a published public key. They do nothing until mail actually gets
signed and sent (next story), but there's no reason to wait.

**Deliberately not included in this handoff**, even though Stalwart's
`dnsZoneFile` field generates them too: the MX record, SPF, the
`_submissions`/`_imaps`/`_pop3s`/`_jmap`/`_caldavs`/`_carddavs` SRV records,
`autoconfig`/`autodiscover`/`ua-auto-config` CNAMEs, and the CAA/MTA-STS/
TLS-RPT records. All of those are mailbox-and-cutover concerns (this
story's explicit out-of-scope list) or optional hardening with no bearing
on getting the host serving. They are listed here so the next person picking
up mailboxes and cutover knows what Stalwart will hand them, not as proposed
changes.

(The MX record is specified under "The MX cutover" above. SPF changes with the
outbound cutover, not with the receive-only step.)

## Sending domains

Everything above provisions `branchleft.co.uk` itself — the domain Stalwart's
setup wizard creates on first boot, with its default **Automatic** DKIM
management. `provision_sending_domain.py` is separate: it creates any
_other_ sending domain the platform needs, starting with the demo sending
domain (`@trypublicpress.co.uk`, never a tenant domain, never the main domain),
and later each tenant's own domain by the same call with a different name.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk \
  'python3 /root/mail-provision/provision_sending_domain.py demo.example'
```

Add `--dkim-only` for a tenant domain, where the MX record and SPF are not
ours to publish (only the DKIM selector is); add `--selector <name>` to use
something other than the default `bl`. `--json` gives the same result as
structured output for scripting.

**Every domain it creates is Manual from the start**, never Automatic: a
created domain gets `dkimManagement: Manual` and one RSA-2048 key under a
fixed selector, generated on the mail host itself and never written to
disk, printed, logged or read back — Stalwart redacts it on every read. The
private key never leaves mx1.

**It only ever creates.** A domain that already has the selector's key is a
no-op; a domain with a key under any _other_ selector, or whose
`dkimManagement` is anything but `Manual`, is refused before any write —
this script will never touch or replace a key already in use, on this
domain or `branchleft.co.uk`'s. Re-running it is always safe: a first run
creates the domain and its key, every run after that is a no-op that
reprints the same records.

**This deliberately does not touch the rotation risk on
`branchleft.co.uk`'s own domain** (see the domain-rotation issue):
that domain was set up by Stalwart's wizard under **Automatic** management,
before this script existed, and already has DKIM keys under selectors this
script did not create — so `plan_sending_domain` refuses it outright (keys
under other selectors) rather than adding anything. A sending domain this
script creates can never have that failure mode, because it is never
anything but Manual.

Run it, then publish the printed records the same way as "DKIM records to
publish" above — at the provider that serves the domain's zone. The DKIM TXT record is required for
every domain; MX, SPF and the DMARC record too unless `--dkim-only` was
used. For the demo domain, the DMARC policy is: `TXT _dmarc.trypublicpress.co.uk v=DMARC1; p=none; adkim=s; aspf=s`

### Verification steps for the demo domain

Once the records are published, verify the setup with two concrete checks:

**DKIM TXT record read-back.** The script prints both the public key and the
selector (default `bl` unless overridden with `--selector <name>`). Query the
published TXT record using the selector the script printed:

```bash
dig +short TXT <selector>._domainkey.trypublicpress.co.uk
```

This must return the DKIM public key that the script printed. If it does not
match, the record is not published or is incorrect at the registrar — republish
and verify again.

**Signed-message check.** Send a test message from the demo domain
(`@trypublicpress.co.uk`) and confirm it arrives with `dkim=pass` in the
recipient's `Authentication-Results` header. This check happens only when
demo-domain mail first flows through the host — a local test send via the
provision scripts does not exercise DKIM signing, only the delivery
forwarding logic verified earlier. Real DKIM validation requires a message
that flows through the mail host's own outbound path to a recipient on a
different provider who can report the auth results.

## Collector submission credential

`67-provision-collector-submission-credential.sh` gives the mail collector
its submission credential. Unlike the credentials above, it may send as any
address in the collector's sending domains (today `trypublicpress.co.uk`),
and never as `branchleft.co.uk` or anything under it. It does that with a
dedicated account, an app password limited to submission, and one
collector-only branch on two server-wide sender expressions.
`check_collector_sender_scope.py` proves the scope on the live server with
one session: one sender accepted, one refused.

How it works, what it refuses and why it is not in `run-all.sh`:
`mail/provision/provision_collector_submission_credential.md`. The owner's
steps for running it on this host are kept in the private operations
repository, not here.

## Zitadel submission credential

`68-provision-zitadel-submission-credential.sh` gives the sign-in service
(Zitadel, on `ops1`) its submission credential. It sends as
`noreply@publicpress.co.uk` and nothing else, using Stalwart's shipped
exact-address rule, so unlike the collector's it edits no server-wide setting
and never restarts Stalwart. It needs the sending domain first:

```bash
python3 /root/mail-provision/provision_sending_domain.py publicpress.co.uk --dkim-only
```

Publish the DKIM record it prints (and a DMARC record if the zone has none),
then run the wrapper over `ssh -t`. It records the secret on this host and
shows it once, only on a terminal; the owner stores it as
`mx1 stalwart / publicpress / zitadel-smtp-submission` and places it on `ops1`
(`ghost-platform-docs`, `control-plane-delivery-runbook.md`, step 7a).
`check_zitadel_sender_scope.py` proves the scope on the live server with no
message body sent. `--dry-run` and `--revoke` behave as the collector's do.

How it works, what it refuses and what a leaked credential can do:
`mail/provision/provision_zitadel_submission_credential.md`.

## How to re-run safely

Every script in `mail/provision/` is idempotent by design — see the table
above. The one operation that is **not** idempotent in the everyday sense
is a full volume wipe (`docker compose down && docker volume rm
stalwart-etc stalwart-data`): that's a deliberate reset back to a fresh
install, not a normal re-run, and it invalidates every secret in the table
above (new admin password, new DKIM keys, new ACME account). **A volume wipe
also invalidates any DKIM records previously published at IONOS** — the new
keys generated by Stalwart will not match the old ones, breaking domain-wide
DKIM signing. After a wipe, regenerate the DKIM records from the live
instance (see "DKIM records to publish" above) and update DNS at IONOS.
Delete `/root/.stalwart-admin-credentials` before the next `run-all.sh` if
you do this, so `configure_stalwart.py` correctly detects bootstrap mode
rather than trying a credential the fresh instance has never seen.

Ordinary re-runs (checking nothing has drifted, or applying a change to one
of these scripts) need no manual steps beyond `run-all.sh` itself.

One thing a **rebuild** leaves half-done, by design rather than oversight:
`30-deploy-stalwart.sh` mints `/opt/stalwart/.env` when it is missing, because
the compose file requires `STALWART_PROMETHEUS_SECRET` and would otherwise abort
the run at step 4 of 13. The generated value is not the one `edge1` holds, so
**Prometheus stops scraping mx1 until an operator copies it across** — the
endpoint stays authenticated and closed in the meantime, so this is a monitoring
gap and not an exposure. The script says so on stderr when it mints one.
Procedure: `mail/RUNBOOK-mx1-prometheus-metrics.md` step 5.

## What remains owner-gated

One thing this procedure cannot do for itself:

- **Publishing the DKIM TXT records** at the registrar — regenerate from the
  live instance via the admin API (see "DKIM records to publish" above). A
  standing requirement rather than a one-time task, because the keys rotate
  with any volume wipe.

**Triggering a renewal manually should not be needed.** The
`AcmeProvider`'s `renewBefore` setting drives Stalwart's own internal
scheduling — after an issuance, the platform records its own next
renewal task due shortly before the certificate expires, not left for a
human to remember (visible live on the `AcmeRenewal` task's `due` field,
`x:Task/get`). If a manual trigger is ever needed anyway (testing, a
suspected scheduling problem),
use `mail/provision/trigger_acme_renewal.py` rather than a raw JMAP call. The
domain's registry id is not stable across a rebuild, and building the request
by hand means copying the admin credential into the operator's own shell.
The script looks the id up live and runs entirely on-box:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@mx1.branchleft.co.uk 'python3 /root/mail-provision/trigger_acme_renewal.py'
```

If a certificate is already valid and not yet due for renewal, Stalwart
itself refuses the request with a clear reason (confirmed live:
`"Certificate for domain branchleft.co.uk is still valid; renewal is not
due until <date>"`) rather than silently wasting a Let's Encrypt request —
this script doesn't need its own guard against that case.

Also standing, unrelated to ACME: anything needing the host provider's
console or CLI writes, and the MX cutover itself — see "The MX cutover" above
for the record and the pre-flight checks.

## What this does not prove

- **Deliverability.** The test sends in "Mailbox provisioning" above are
  local, host-to-host: they prove Sieve forwarding works, not inbox placement,
  spam scoring, or anything DNS-cutover-dependent. Warm-up, DMARC alignment
  and seed-list placement testing are separate work.
- **The MX cutover.** Mailboxes exist and forwarding is proven, but nothing
  here changes which server actually receives the domain's mail — see "The MX
  cutover" above.
- **Any sending application's actual use of a submission credential.** The
  credential itself is proven (real SMTP submission, real sender and IMAP
  restriction); nothing here exercises the calling application's code.
- **Sieve behaviour at real mail volume.** The forwarding scripts are proven
  correct for one message each, not under sustained load or against
  malformed or adversarial mail. There is no reason to expect a problem — this
  is Stalwart's own Sieve engine, not custom logic — it is simply untested.
- **Unattended renewal actually firing on schedule.** A real issuance is
  confirmed; the _next_ one happening automatically, ~90 days out, with nobody
  re-running anything, is a scheduling claim backed by Stalwart's own recorded
  due date rather than an observation.
- **Stalwart's brute-force protection under real load.** This relies on its
  documented default behaviour, not an executed attack simulation against
  production infrastructure. The _scan-ban_ half was triggered for real,
  repeatedly, by ordinary verification traffic (see "Scan-ban" above) — that
  part is verified; the higher-volume auth-failure thresholds are not.
