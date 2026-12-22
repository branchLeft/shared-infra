# Signing-key spike

A throwaway lab. It asks whether one DKIM key on Stalwart can sign and authorise mail for every
sub-name under one sending domain, so that a customer's `<slug>.sites.<domain>` address needs no
per-customer work on the mail server.

It runs nothing on any host. The lab is a private Docker network marked `--internal` (no route
out), one Stalwart container at the version pinned in `mail/provision/docker-compose.yml`, and an
SMTP sink that keeps the raw bytes of each message. Passwords and keys are made by the program at
run time, written only to a `0600` file in a temporary directory, and never printed. The names are
made-up `.test` names. No real mail server, DNS record, account or key is touched. Containers, the
network and any new volume are removed in a `finally` straight after the run.

Run it with `SIGNSPIKE_DOCKER=1 python3 mail/signing-key-spike/signing_key_spike.py`. Unit tests
(no Docker): `python3 -m unittest discover -s mail/signing-key-spike -p 'test_*.py' -v`.

## The questions

- **A.** Can the server sign a message from `hello@alice.sites.example.test` with the key of
  `sites.example.test` (`d=sites.example.test`), when `alice.sites.example.test` is not created?
- **B.** Can one submission account send as any name under `sites.example.test`, and be refused for
  `hello@example.test`, `hello@other.test` and `hello@sites.example.test.evil.test`, by one rule?
- **C.** Is a message from a domain outside `sites.example.test` left unsigned by that key? And can
  the account of another domain send as a name under `sites.example.test`?

## Where the setting lives at v0.16.17

The public documentation names `dkimSignDomain` on `MtaStageData`. At the pinned version it is on
**`SenderAuth`**. The first run of this spike wrote it to `MtaStageData` and the server refused it:

```
"notUpdated":{"singleton":{"type":"invalidPatch","description":"Invalid property","properties":["dkimSignDomain"]}}
```

The same name on `SenderAuth` is accepted. The shipped value was read with `x:SenderAuth/get` at run
time (see "SenderAuth as shipped" below). The source reading that places the rule on `SenderAuth` at
the `v0.16.17` tag was read by the coordinator (`crates/common/src/config/smtp/auth.rs`, line 93);
the live results below confirm it. The earlier `MtaStageData` attempt is kept here as a result, not as the
answer to A.

## Results

Stalwart `v0.16.17`, image `stalwartlabs/stalwart:v0.16.17@sha256:a8108e19…dfa`. Recorded run: run 5
(`mail/signing-key-spike/signing_key_spike.py` with no arguments). The "reply" column is the
server's own line; the "verifier" column is the program's output.

**Before the rule** (the shipped `SenderAuth` value):

| Phase | Submitted as | Envelope sender | Server's reply | Verifier |
|---|---|---|---|---|
| before | `submit@sites.example.test` | `hello@sites.example.test` | `250 accepted for delivery` | `accepted; PASS d=sites.example.test s=bl (RSA-SHA256 over the signed headers verifies)` |
| before (A) | same | `hello@alice.sites.example.test` | `250 accepted for delivery` | `accepted; no DKIM-Signature header` |
| before (B) | same | `hello@bob.sites.example.test` | `250 accepted for delivery` | `accepted; no DKIM-Signature header` |
| before (B) | same | `hello@other.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| before (B) | same | `hello@example.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| before (B) | same | `hello@sites.example.test.evil.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| before (C) | `hello@other.test` (its own account) | `hello@other.test` | `250 accepted for delivery` | `accepted; no DKIM-Signature header` |

**After the rule** (`SenderAuth.dkimSignDomain` written and the server restarted):

| Phase | Submitted as | Envelope sender | Server's reply | Verifier |
|---|---|---|---|---|
| after (control) | `submit@sites.example.test` | `hello@sites.example.test` | `250 accepted for delivery` | `accepted; PASS d=sites.example.test s=bl (RSA-SHA256 over the signed headers verifies)` |
| after (A) | same | `hello@alice.sites.example.test` | `250 accepted for delivery` | `accepted; PASS d=sites.example.test s=bl (RSA-SHA256 over the signed headers verifies)` |
| after (B) | same | `hello@bob.sites.example.test` | `250 accepted for delivery` | `accepted; PASS d=sites.example.test s=bl (RSA-SHA256 over the signed headers verifies)` |
| after (B) | same | `hello@other.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| after (B) | same | `hello@example.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| after (B) | same | `hello@sites.example.test.evil.test` | `550 5.7.1 Sender address not allowed.` | `refused: 550 5.7.1 Sender address not allowed.` |
| after (C) | `hello@other.test` (its own account) | `hello@other.test` | `250 accepted for delivery` | `accepted; no DKIM-Signature header` |
| after (borrow) | `hello@other.test` (its own account) | `hello@alice.sites.example.test` | `501 5.5.4 You are not allowed to send from this address.` | `refused: 501 5.5.4 You are not allowed to send from this address.` |

**Live verifier check** (the signed A message from the after phase, with one body byte changed,
`A plain test message.` → `B plain test message.`):

```
{"judgement": "accepted; FAIL d=sites.example.test s=bl (body hash does not match the body)", "tamper_check": "one body byte changed in the signed A message"}
```

### A, answered

**PROVEN with the rule in place.** Before the rule, `hello@alice.sites.example.test` was accepted with no
DKIM-Signature. After the rule, the same sender is accepted and carries `d=sites.example.test s=bl`,
which the verifier passes against the key the program generated. Nothing in the message was changed
between the two signings except the rule.

### B, answered

**PROVEN.** One account and one `isSenderAllowed` rule. Two sub-names are accepted, both before and
after the rule. The three other names are refused at `MAIL FROM` with `550 5.7.1 Sender address not
allowed.`, both before and after. The lookalike is refused because `sites.example.test.evil.test` does
not end in `.sites.example.test`.

### C, answered

**PROVEN for the rule in this run.** `hello@other.test` from its own account is accepted and carries no
signature, before and after. The sites key does not sign a sender outside `sites`.

**The borrow case is refused.** The `other.test` account sending as `hello@alice.sites.example.test` is
refused by the server with `501 5.5.4 You are not allowed to send from this address.` That line is
Stalwart's exact-address check (`mustMatchSender`), not the sender rule. The rule was not needed to
refuse it; the account's own address is the only sender it may use.

## SenderAuth as shipped, and the value accepted

Shipped (read with `x:SenderAuth/get`, printed as `SenderAuth_shipped`):

```json
{"dkimSignDomain": {"else": "false", "match": {"0": {"if": "is_local_domain(sender_domain) && !is_empty(authenticated_as)", "then": "sender_domain"}}}}
```

Stored after the write (printed as `SenderAuth_stored`):

```json
{"dkimSignDomain": {"else": "false", "match": {"0": {"if": "authenticated_as == 'submit@sites.example.test' && (sender_domain == 'sites.example.test' || ends_with(sender_domain, '.sites.example.test'))", "then": "'sites.example.test'"}, "1": {"if": "is_local_domain(sender_domain) && !is_empty(authenticated_as)", "then": "sender_domain"}}}}
```

The sites branch comes first. For any other sender the shipped branch and its `else` apply unchanged.

## Negative and partial results

- **The first attempt wrote to `MtaStageData`.** It was refused with the `invalidPatch` line above. That
  is the reason for the move, not a result about signing.
- **The first runs dropped two connections** (the lookalike and C). Stalwart's trace showed the default
  inbound throttle (`smtp.rate-limit-exceeded`, `limit = [5, 1000ms]`) refusing the sixth and seventh
  connections from one address within a second. The program waits 1.5 s between submissions. Every
  result above is from a run with that wait.
- **Not settled: a sender domain created later.** This run never creates `alice.sites.example.test`,
  as the question requires, so the behaviour once such a domain exists is not shown.
- **Not settled: the DMARC side.** The requirement below is from the specification; no receiving server
  was run.
- **The lab has no DNS.** The DNS, SpamPyzor, webui and ACME warnings in Stalwart's log are expected and
  do not affect these results.

## The settings used

Written over Stalwart's JMAP admin API (`x:*` methods), in the order the program does them:

- `x:Domain/set`: `sites.example.test` and `other.test`, each `dkimManagement: {"@type": "Manual"}`.
  No domain `alice.sites.example.test` is created.
- `x:DkimSignature/set`: one key on `sites.example.test`, `@type: Dkim1RsaSha256`, `selector: bl`, a
  2048-bit RSA key made by `openssl genpkey` at run time.
- `x:Account/set`: `submit@sites.example.test` (no password) and `hello@other.test`.
- `x:AppPassword/set` for each account: `permissions: {"@type": "Replace", "permissions": {"authenticate": true, "emailSend": true}}`.
- `x:MtaStageAuth/set` (`mustMatchSender`): `match: authenticated_as == 'submit@sites.example.test' → false`, else `true`.
- `x:MtaStageMail/set` (`isSenderAllowed`): `match: authenticated_as == 'submit@sites.example.test' → sender_domain == 'sites.example.test' || ends_with(sender_domain, '.sites.example.test')`, else the shipped `!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain)`.
- `x:MtaRoute/set`: a `Relay` route named `relay` to the sink on port 2525, plain SMTP.
- `x:MtaOutboundStrategy/set`: `route` is `local` for local recipients and `relay` otherwise.
- `x:Tracer/set`: a `Stdout` tracer at level `trace`, for the rate-limit line above.
- **After the "before" phase:** `x:SenderAuth/set` with `dkimSignDomain` as in "The value accepted" above,
  then a restart and a read-back.

## What a receiving server would need (requirement, not tested here)

From the DMARC specification (RFC 7489): a DKIM signature passes the alignment check for the `From`
domain only when the signing domain matches it. In relaxed mode (`adkim=r`), a `d=` that is a parent of
the `From` domain aligns. In strict mode (`adkim=s`) it does not. So if mail from
`hello@alice.sites.example.test` is signed with `d=sites.example.test`, the DMARC policy that applies
must allow relaxed alignment: `adkim=r`. The live run did not read a DMARC record or run a receiver.

## Clean-up

The program removes the containers, the network and any volume that did not exist before the run, in a
`finally`. Run 5 printed no `removed volume` lines, so no new volume was made. After run 5 both
`docker ps -a` and `docker network ls` showed nothing with `signspike` in the name.
