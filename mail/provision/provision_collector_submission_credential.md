# The collector's submission credential

`provision_collector_submission_credential.py`, run by
`67-provision-collector-submission-credential.sh`, gives the mail collector
one SMTP submission credential on Stalwart. It can send as any address in
`COLLECTOR_SENDING_DOMAINS`, and as nothing else. It can never send as the
main domain, `branchleft.co.uk`, or anything under it.

It also sends as, and is signed as, every name under the parent
`sites.publicpress.co.uk`, through one DKIM key on that parent. The platform
domain, `publicpress.co.uk`, is never a sender of the collector.
`check_collector_sender_scope.py` proves that on the live server.

Everything below was read from Stalwart's source at the pinned version,
`v0.16.17` (`docker-compose.yml`), and from its documentation for the two
settings involved:
[MAIL stage, "Allowed senders"](https://stalw.art/docs/mta/inbound/mail#allowed-senders)
and [AUTH stage, `mustMatchSender`](https://stalw.art/docs/mta/inbound/auth).

## Why this is a different shape from the other credentials

Every other submission credential here sends as exactly one address, its
account's own, and Stalwart's default `mustMatchSender = true` enforces that.
That check is an exact-address match: the sender must equal the account's
address or one of its aliases (`crates/smtp/src/inbound/mail.rs`). It cannot
say "any local part of this domain".

The collector needs exactly that. It submits mail drained from demo and
tenant hosts, whose Ghost instances choose their own local parts, and a demo
visitor holds administrator rights over the address their slot sends from.
So the restriction has to be per domain, and it has to hold at the mail host
whatever a slot asks for.

## What it reconciles

All through the loopback admin API, the same `x:<Type>/get` and
`x:<Type>/set` methods `configure_stalwart.py` uses.

1. **An account, `collector@trypublicpress.co.uk`, with no password of its
   own.** Nothing can sign in as it except the app password below. With
   `mustMatchSender` off for it, its own address grants nothing.
2. **One app password on that account**, with permissions **replaced** by
   exactly `authenticate` and `emailSend`. Those are the only two an SMTP
   submission asserts (`crates/common/src/auth/authentication.rs`,
   `crates/smtp/src/inbound/auth.rs`). `Replace` intersects the list with
   the account's own permissions (`crates/common/src/auth/access_token.rs`),
   so this credential cannot open IMAP, POP3, JMAP or DAV. The other
   credentials use `Disable` of `imapAuthenticate` instead. Stalwart returns
   the secret once, and the script appends it to
   `/root/.stalwart-service-credentials` under the label `collector-smtp`.
   The secret is never printed.
3. **One extra branch on three server-wide expressions.** Each branch
   matches only `authenticated_as == 'collector@trypublicpress.co.uk'`. Each
   expression's `else` stays Stalwart's shipped default, so every other
   account behaves exactly as before.

| Setting                        | Collector's branch                                                                                                                                                                                   | Everyone else (shipped default)                                                                 |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `SenderAuth.dkimSignDomain`    | `authenticated_as == 'collector@…' && (sender_domain == 'sites.publicpress.co.uk' \|\| ends_with(sender_domain, '.sites.publicpress.co.uk'))` → `'sites.publicpress.co.uk'`, then the shipped branch | `is_local_domain(sender_domain) && !is_empty(authenticated_as)` → `sender_domain`, else `false` |
| `MtaStageMail.isSenderAllowed` | `sender_domain == 'trypublicpress.co.uk' \|\| sender_domain == 'sites.publicpress.co.uk' \|\| ends_with(sender_domain, '.sites.publicpress.co.uk')`                                                  | `!is_empty(authenticated_as) \|\| !key_exists('spam-block', sender_domain)`                     |
| `MtaStageAuth.mustMatchSender` | `false`                                                                                                                                                                                              | `true`                                                                                          |

`SenderAuth.dkimSignDomain` is the setting the lab read on `SenderAuth` at
the pinned version (`git show 065eb3ba:mail/signing-key-spike/README.md`).
It signs a message from the collector for a name under the parent as the
parent, so one key covers every customer name there, and no name is signed
as anything else.

`isSenderAllowed` is evaluated on every `MAIL FROM`. When it is false, the
reply is `550 5.7.1 Sender address not allowed.` Several sending domains are
joined with `||`, the same operator Stalwart's own default uses.

Both checks act on the SMTP envelope sender (`MAIL FROM`).

**Trust.** Because the parent is one name, the collector is then trusted for
every name under it. Nothing here checks which name a Ghost slot asks for.
So the collector's own check of who may send as whom must be live before
this script runs against the production server.

## Failure modes

There are three ways an expression can fail. Only the third is open, and it
needs a version upgrade to arise.

- **It fails to evaluate on a message.** Stalwart treats both as `true`
  (`unwrap_or(true)` at each call site). `mustMatchSender = true` then refuses
  every collector sender, because the collector account owns no address it
  could legitimately send as. Closed.
- **It fails to compile when written.** The admin API compiles every
  expression on `/set` and rejects one that does not parse
  (`crates/jmap/src/registry/set.rs`). The script stops on that rejection.
  Because the domain check is written first, a rejected domain check means
  `mustMatchSender` is never relaxed. Closed.
- **It fails to compile at startup after a Stalwart upgrade.** Here Stalwart
  logs the error and silently uses that field's shipped default
  (`compile_expr`, `crates/common/src/expr/if_block.rs`). If only
  `isSenderAllowed` fell back like this, the collector would be exempt from
  the exact-address check and not held to its domains. **Open.** So after
  any change to the pinned Stalwart version, re-run
  `check_collector_sender_scope.py` before the collector sends again.
  A unit test enforces the reminder: it fails when `docker-compose.yml` pins
  a version other than `VERIFIED_STALWART_VERSION`, and its message says to
  re-run the check and then update that constant.

The write order is fixed: the signing rule, then the sender rule, then
`mustMatchSender` is relaxed. So during a run no name is accepted unsigned, and
there is no moment where the collector is exempt from the exact-address check
but not yet held to its domains.

`--dry-run` performs every read and every refusal, prints what it would
write, and writes nothing.

## What it refuses, before writing anything

- **A sending domain that is the main domain or under it**, or anything that
  is not a plain lower-case domain name. That pattern also keeps a quote out
  of the expression. The unit tests fail if the committed set ever includes
  the main domain.
- **Any of the three expressions holding something it did not write.** Only
  Stalwart's default, or this script's own earlier output (the same collector
  branch, perhaps with a different domain list), is replaced. A hand edit is
  never overwritten.
- **`MtaStageMail.rewrite` or `MtaStageMail.script` being set.** Both run
  after `isSenderAllowed` and can change the envelope sender. With
  `mustMatchSender` off for the collector, nothing would check it again.
- **A sending domain that does not exist on the server yet.**
  `provision_sending_domain.py` creates them.
- **The platform domain, or any name under it, as a sending domain.** Only
  `sites.publicpress.co.uk` is accepted as the parent, and only exactly.
- **The parent missing, or not having exactly one active DKIM key under the
  selector `bl`.** Two active keys would sign each message twice. The script
  creates neither; `provision_sending_domain.py sites.publicpress.co.uk
--dkim-only` does.
- **`SenderAuth.dkimSignDomain` holding anything but Stalwart's shipped value
  or this script's own.** An absent value counts as unrecognised.
- **A sender rule whose `then` is not a `||` list of this script's own two
  forms** (`sender_domain == 'name'` and `ends_with(sender_domain, '.name')`).
  A hand-written `then` under the collector's condition is never overwritten.
- **A secret recorded under `collector-smtp` with no matching credential on
  the server.** A second line under the same label would be shadowed by the
  stale first one.

An app password that exists on the server with nothing recorded locally is
the orphaned case. It is reported and exits non-zero, as in
`provision_website_submission_credential.py`.

## Idempotence and restart

A run against reconciled state with no restart owed makes only GET calls and
does not restart Stalwart. When any of the three expressions changes, the script
first creates a restart marker, `/root/.stalwart-collector-restart-owed`, mode
0600, before its first write. It then writes the expressions, restarts Stalwart
once, before it creates the account or the credential, and waits for the admin
API to answer, the same way `configure_stalwart.py` does. Only then does it
remove the marker. Restarting at that point means a failure later in the run
cannot leave expressions that are stored but not loaded.

The marker is what makes that hold across runs. If a restart fails, or the
run crashes after its last write, the marker stays. The next run then restarts
Stalwart even though it writes nothing, and prints
`provision_collector_submission_credential: restarted stalwart to finish an earlier run's changes`. A run that restarts because it wrote a rule prints the
usual `... restarted stalwart to apply changes`. Either line counts as a change.
A marker that is a link, or anything other than a regular file, is refused
before any write, and so is a marker that cannot be created. A clean run
creates no marker.

`--dry-run` writes no marker. It ends with `restart stalwart` in its plan
whenever a restart is owed, either from a rule it would write or from a marker
already present. `--revoke` leaves the marker alone.

At the end, the script reads all three back and fails if they differ from what
was written.

That read-back proves storage, not enforcement.
`check_collector_sender_scope.py` proves enforcement.

## Revoking

`--revoke` destroys the collector's app password and removes its line from
the service-credentials file, leaving every other line in place. It leaves
the account and all three expressions alone: they only match the collector
account, which cannot sign in once its app password is gone. Running the
wrapper again afterwards mints a fresh credential.

## Why it is not in `run-all.sh`

Its sending domains have to exist first, and `run-all.sh` does not create
them: `provision_sending_domain.py` takes the domain as an argument. Run it
after that step, on its own.

## Adding a tenant domain

Create the domain with `provision_sending_domain.py <domain> --dkim-only`.
Then add it to `COLLECTOR_SENDING_DOMAINS` and re-run the wrapper. The script
recognises its own earlier branch and replaces it. Then re-run the check.

## The check

`check_collector_sender_scope.py` runs on the mail host. It opens one SMTP
session to port 587 with STARTTLS, authenticates once with the recorded
secret, and runs two transactions.

1. **Accept:** `MAIL FROM` an address in a sending domain, and one under the
   parent, `scope-check.sites.publicpress.co.uk`, each to a local mailbox on
   the main domain that has no forwarding script. Every step must return
   `250`. This is the control: if the credential cannot
   submit at all, a refusal in step 2 would prove nothing. The address is
   deliberately **not** the account's own: Stalwart's default exact-address
   check accepts the account's own address with no domain rule loaded, so
   only a different address can show the rule is active. The script refuses
   to run with the account's own address.
2. **Refuse:** `MAIL FROM` an address in the main domain, in
   `publicpress.co.uk`, and in two look-alikes, `sites.publicpress.co.uk.invalid` and
   `xsites.publicpress.co.uk`.
   Each must return a permanent `5xx`. A `4xx` is a deferral, not a refusal,
   and fails the check.

One session and one login keep the probe to a single connection. Repeated
connections and authentication failures count towards Stalwart's auto-ban. A
refused `MAIL FROM` does not. On an authentication failure, the script says
stop rather than retry.
