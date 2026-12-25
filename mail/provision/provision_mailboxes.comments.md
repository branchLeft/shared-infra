# Comment narrative for `provision_mailboxes.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Provisions branchLeft's own mailboxes on Stalwart.

The design narrative (the Sieve mechanism, the List<T> encoding, idempotency
and secrets handling) is in mail/RUNBOOK-mx1-provision.md under
"Mailbox provisioning script: design notes". `--domain D --only L` (both or
neither) creates only L@D, and the same file holds the flag runbook.
```

## Block 2 (source lines 32-45)

```text
Real mailboxes this script provisions (extended for
abuse@ -- required as a receivable contact address for Microsoft SNDS
ownership verification and RFC 2142 abuse-reporting convention -- and for
blog@ -- the account the blog's submission-only SMTP credential
authenticates into and sends as, see provision_website_submission_credential.py
-- and for acme@ -- the Hetzner edge's ACME_EMAIL, see hetzner/RUNBOOK-edge.md
-- and for alerts@ -- the account Alertmanager's submission-only SMTP
credential authenticates into and sends as, see hetzner/RUNBOOK-monitoring.md
-- and for noreply@ -- the account Nextcloud's submission-only SMTP
credential authenticates into and sends as, see
mail/RUNBOOK-mx1-provision.md#nextcloud-submission-credential
-- and for psl@ -- the role contact published in the Public Suffix List
entry for sites.publicpress.co.uk, which the list's maintainers email and
expect answered within 30 days, see mail/RUNBOOK-mx1-provision.md#mailbox-provisioning)
-- and for outcomes@ on each of RETURN_PATH_DOMAINS -- the return path for delivery-outcome
notices. The collector may send only as a domain in COLLECTOR_SENDING_DOMAINS, so the return
path must sit on the collector's domain, and on sites.publicpress.co.uk for the sites key. It is a
plain mailbox with no copy-forward to rob@. The sites domain is created by the sites_key switch;
while a domain is absent the run logs one skip line and creates nothing there.
```

## Block 3 (source lines 56-61)

```text
`--domain D --only L` creates exactly L@D and nothing else. Both flags are
required together; with neither, the script behaves exactly as it always
has. D must be one of these domains (a closed set, not a pattern: a typo or
a hostile argument can never mint an account on a domain nobody listed), and
L must match ONLY_LOCALPART_PATTERN. A domain is added here in the change
that needs it, never taken from the command line.
```

## Block 4 (source lines 71-75)

```text
The exact script every role address gets -- `:copy` (RFC 3894) so the
original delivery to the role mailbox is kept, not suppressed, alongside
the redirected copy. Pure and parameterised on the forward target purely
so tests don't hardcode a live email address twice.
```

## Block 5 (source lines 117-121)

```text
The key a mailbox's secret is recorded under in MAILBOX_CREDENTIALS_PATH.
The main domain keeps the bare local part (the file's existing format);
any other domain uses the full address, so hello@blog.branchleft.co.uk and
a later hello@branchleft.co.uk can never share or reuse one secret.
```

## Block 6 (source lines 126-130)

```text
Whether the mailbox gets the copy-forward to rob@. On the main domain
that is exactly ROLE_ADDRESSES, as it always was; on any other domain
every mailbox the script is asked to create does (rob@ lives only on the
main domain, so there is no loop).
```

## Block 7 (source lines 143-147)

```text
The actual x:Account/set create object for one mailbox -- separated
from plan_account_creates so the domain_id substitution (impure-adjacent:
depends on a value fetched from the live domain list) has a single,
directly testable place to live.
```

## Block 8 (source lines 157-165)

```text
Pure diff for one role account's forwarding script. `existing` is
None if no script named SIEVE_SCRIPT_NAME exists yet for that account,
else {"id", "isActive", "contents"} (contents already downloaded by the
caller -- this function does no I/O). Returns one of:
"create"   -- no script by this name exists yet
"update"   -- a script exists but its content has drifted
"activate" -- content matches but it isn't the active script
"none"     -- content matches and it's already active
```

## Block 9 (source lines 217-228)

```text
Reuses a secret already recorded for `local` if one exists, otherwise
calls `generate_secret()` for a fresh one. Recorded secrets are written
to disk *before* the create call that uses them (see
`_reconcile_accounts`), so a create that reports success but whose
response never arrives (crash, reboot, dropped connection) leaves a
secret on disk that already matches whatever Stalwart actually set --
the next run must reuse it, not generate and record a different one,
or the account becomes permanently unrecoverable (no companion
mailbox-password-reset tool exists; rotate_admin_credential.py only
handles the single admin credential). `generate_secret` is injected
so this stays testable without patching the `secrets` module.
```

## Block 10 (source lines 350-365)

```text
Returns {local_part: account_id} for all of MAILBOXES (or, for a
targeted run, the `mailboxes` given on `domain`), creating whichever
don't exist yet.

Ordering matters here: the secret is resolved and persisted to disk
*before* the x:Account/set call that uses it, not after. If that call's
response is lost after Stalwart already applied it (crash, reboot,
dropped connection), the secret already on disk is guaranteed to be the
one that was actually sent -- a re-run either finds the account already
exists (nothing left to do) or retries the same create with the same
secret (resolve_mailbox_secret reuses a recorded one rather than
generating a new one). Persisting *after* a successful-but-unconfirmed
create would instead risk a real mailbox with a password that never
reached disk and no way to recover it short of a manual admin-console
reset.
```

## Block 11 (`--return-path-only`, `--read-only`)

```text
`--return-path-only` makes outcomes@ on each RETURN_PATH_DOMAINS domain, only when it is absent,
and prints one JSON object (address to present, created, would-create or domain-absent). It is run
by the mail_reconcilers role's delivery report switch, after the sites_key switch. `--read-only`
(with it alone) writes nothing: no set call and no secret line. Neither flag combines with
--domain/--only: that is refused, exit 2, before any credential is read. A new return-path account
gets a size quota, because a stranger can write to it; an existing one is never updated.
```
