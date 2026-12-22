# Signing-key spike

A throwaway lab. It asks whether one DKIM key on Stalwart can sign and authorise mail for every
sub-name under one sending domain, so that a customer's `<slug>.sites.<domain>` address needs no
per-customer work on the mail server.

It runs nothing on any host. The lab is a private Docker network marked `--internal` (no route
out), one Stalwart container at the version pinned in `mail/provision/docker-compose.yml`, and an
SMTP sink that keeps the raw bytes of each message. Every password and key is made by the program at
run time, written only to a `0600` file in a temporary directory, and never printed. The names are
made-up `.test` names. No real mail server, DNS record, account or key is touched.

Run it with `SIGNSPIKE_DOCKER=1 python3 mail/signing-key-spike/signing_key_spike.py`. Unit tests
(no Docker): `python3 -m unittest discover -s mail/signing-key-spike -p 'test_*.py' -v`.

## The questions

- **A.** Can the server sign a message from `hello@alice.sites.example.test` with the key of
  `sites.example.test` (`d=sites.example.test`), when `alice.sites.example.test` is not created?
- **B.** Can one submission account send as any name under `sites.example.test`, and be refused for
  `hello@example.test`, `hello@other.test` and `hello@sites.example.test.evil.test`, by one rule?
- **C.** Is a message from a domain outside `sites.example.test` left unsigned by that key?

## Results

Stalwart `v0.16.17`, image `stalwartlabs/stalwart:v0.16.17@sha256:a8108e19…dfa`. Run 4 (the recorded
run). The judgement column is the program's own output, one line per case:

| Case | Submitted as | Envelope sender | Server's reply | What the verifier says | Result |
|---|---|---|---|---|---|
| Control | `submit@sites.example.test` | `hello@sites.example.test` | 250 accepted | `PASS d=sites.example.test s=bl` | Signed by the key: PROVEN |
| A | same | `hello@alice.sites.example.test` | 250 accepted | no DKIM-Signature header | Not signed by the key: PROVEN for this configuration |
| B (accepted) | same | `hello@bob.sites.example.test` | 250 accepted | no DKIM-Signature header | Sub-name accepted by the rule: PROVEN |
| B (refused) | same | `hello@other.test` | `550 5.7.1 Sender address not allowed.` | refused at MAIL FROM | PROVEN |
| B (refused) | same | `hello@example.test` | `550 5.7.1 Sender address not allowed.` | refused at MAIL FROM | PROVEN |
| B (refused) | same | `hello@sites.example.test.evil.test` | `550 5.7.1 Sender address not allowed.` | refused at MAIL FROM | PROVEN |
| C | `hello@other.test` (its own account) | `hello@other.test` | 250 accepted | no DKIM-Signature header | Not signed by the sites key: PROVEN for this run |

### A, in detail

- **The setting the public documentation names does not exist on v0.16.17.** Writing
  `dkimSignDomain` to `MtaStageData` was refused:
  `"notUpdated":{"singleton":{"type":"invalidPatch","description":"Invalid property","properties":["dkimSignDomain"]}}`.
  `MtaStageData/get` lists no such property. The name appears in the binary only inside report
  settings and metric labels. So the question "can it be set" is answered **DISPROVEN** for that
  setting.
- **Without any setting, the sub-name is not signed.** The table's A row: accepted, no signature.
- **Not settled:** whether some other setting, such as a domain alias, would make the server sign
  `alice.` with the parent's key. The alias route needs `alice.sites.example.test` created as a domain,
  which the question excludes, so it was not tested.

### B, in detail

One account (`submit@sites.example.test`, no password of its own, mustMatchSender off for that account
only) and one rule for `MtaStageMail.isSenderAllowed`. The rule accepts the sub-names and refuses
the three other names. The three refusals are `550 5.7.1 Sender address not allowed.` at `MAIL FROM`,
before any message is accepted. The lookalike is refused because `sites.example.test.evil.test` does
not end in `.sites.example.test`.

### C, in detail

C sends from `hello@other.test` as its own account, with Stalwart's shipped rules. The message is
accepted and carries no DKIM-Signature at all, so the sites key did not sign it. This shows the key
is not used for a sender outside `sites`. It does not show what would happen if the signing rule
were written as a constant `'sites.example.test'`; that was not tested.

### Negative and partial results

- **Verifier refusal.** The live messages above are all either signed and passing or unsigned. The
  refusal path is shown by the unit tests, not by a live message: changing one byte of the body is
  refused (`test_one_changed_body_byte_is_refused`), and changing one signed header byte is refused
  (`test_one_changed_signed_header_byte_is_refused`). Those tests sign with openssl, not with the
  verifier's own code. Passing: `test_good_signature_passes`.
- **Throttle (not a signing result).** The first runs dropped two connections, the lookalike and C.
  Stalwart's trace (`smtp.rate-limit-exceeded`, `limit = [5, 1000ms]`, `MtaInboundThrottle`) showed the
  default inbound throttle refusing the sixth and seventh connections from one address within a second.
  The program now waits 1.5 s between submissions. The refusals and the signing results above are from
  the run with that wait.
- **The lab's DNS.** The network has no DNS. The DNS-related warnings in Stalwart's log (the SpamPyzor
  lookup, the webui download, ACME) are expected and do not affect these results.

## The settings used

Written over Stalwart's JMAP admin API (`x:*` methods), in the order the program does them:

- `x:Domain/set`: `sites.example.test` and `other.test`, each `dkimManagement: {"@type": "Manual"}`.
  No domain `alice.sites.example.test` is created.
- `x:DkimSignature/set`: one key on `sites.example.test`, `@type: Dkim1RsaSha256`, `selector: bl`,
  a 2048-bit RSA key made by `openssl genpkey` at run time.
- `x:Account/set`: `submit@sites.example.test` (no password), and `hello@other.test`.
- `x:AppPassword/set` for each account: `permissions: {"@type": "Replace", "permissions": {"authenticate": true, "emailSend": true}}`.
- `x:MtaStageAuth/set` (`mustMatchSender`): `match: authenticated_as == 'submit@sites.example.test' → false`, else `true`.
- `x:MtaStageMail/set` (`isSenderAllowed`): `match: authenticated_as == 'submit@sites.example.test' →
  sender_domain == 'sites.example.test' || ends_with(sender_domain, '.sites.example.test')`, else the shipped
  `!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain)`. `ends_with` is accepted by v0.16.17.
- `x:MtaRoute/set`: a `Relay` route named `relay` to the sink on port 2525, plain SMTP.
- `x:MtaOutboundStrategy/set`: `route` is `local` for local recipients and `relay` otherwise.
- `x:Tracer/set`: a `Stdout` tracer at level `trace`, for the log lines quoted above.

## What a receiving server would need (requirement, not tested here)

From the DMARC specification (RFC 7489): a DKIM signature passes the alignment check for the `From`
domain only if the signing domain matches it. In relaxed mode, a `d=` that is a parent of the `From`
domain is aligned. In strict mode (`adkim=s`), it is not. So if mail from `hello@alice.sites.example.test`
is signed with `d=sites.example.test`, the DMARC record that applies to the `From` domain must allow
relaxed alignment: `adkim=r` on the policy in the parent's record. This lab did not run a receiving
server or read a DMARC record, so this is a requirement from the specification, not a result.

## Clean-up

The program removes the containers, the network and any volume that did not exist before the run, in a
`finally`. The run's output ends with the removed volume names. Check afterwards:
`docker ps -a --format '{{.Names}}' | grep signspike` and `docker network ls --format '{{.Name}}' | grep signspike`.
Both printed nothing after run 4.
