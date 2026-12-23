# provision_sending_domain.py

The module docstring of `provision_sending_domain.py` kept its summary; the rest of the narrative, usage notes and rationale is below, unchanged.

The same call serves the demo sending domain and a tenant's domain -- only
the name differs. `--dkim-only` is for a domain whose MX and SPF belong to
someone else (a tenant's), so only the DKIM record is ours to publish.

**It never touches a key that already exists.** A domain that already has
the selector's key is a no-op; a domain with any _other_ key, or one whose
keys Stalwart manages itself, is refused before any write -- adding a key
there would make Stalwart sign production mail under a selector nobody has
published. See "Sending domains" in mail/RUNBOOK-mx1-provision.md.

**The key is fixed, not rotated.** A created domain gets
`dkimManagement: Manual`. Stalwart's default is `Automatic`, which carries
a rotation schedule and date-stamped selectors; its rotation needs
Stalwart-managed DNS, which this estate does not use, and a key rotated
under a hand-published record fails DKIM for every message after it. Manual
means Stalwart never generates, retires or deletes a key on this domain on
its own.

Stalwart will not generate a key for a Manual domain, so this script does:
`openssl genpkey` on the mail host itself, piped straight into the loopback
API call. The private key is never written to disk, printed or logged, and
never leaves the host. Stalwart redacts it on every read.

## `--json` and the public half

With `--json`, an answer that has a key also has `ssh_public_key`: the same public value as the
record, written as one `ssh-rsa` line that OpenSSH reads. It is made only from an RSA-2048 key with
exponent 65537; any other key, and any value that is not a public key in that exact layout (a
PKCS#8 private key among them), is refused with exit 2 and nothing is printed. The line is 372
characters after `ssh-rsa `, with no comment. The role writes it to a root-owned file for the zone's
check.

## `--read-only`

Reads and plans exactly as a normal run does, and writes nothing. If the domain and its key are
there, the answer is the same as a second run's: `changed: false` and the one record. If anything
would be made, it prints `would create ...` (text) or `changed: true` with no records (`--json`),
and exits 0. It never generates a key, so no private key exists in a read-only run. Refusals keep
exit 2, and an unreachable API keeps exit 1. The sites_key switch's plan uses it, so a plan shows
the DNS line of a key that is already there.
