# Comments moved from `cloudInit.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface CloudInitArgs {`)

```text
The first-boot user-data every platform host is created with. It runs once, so it only
makes the host reachable (`root` owner key, `deploy` CI key); `provision/` is re-runnable.
`PRIVATE_ONLY_BOOTCMD` is the one exception: its commands re-run on every boot.
The reasoning behind each block: hetzner-host/README.md, "Notes kept from the source".
```

## Block 2 (above `deployPublicKey?: pulumi.Input<string>;`)

```text
OpenSSH public key of the CI deploy keypair for this host. Public half
only — the private half exists solely as a GitHub Actions secret and
must never reach this repository. A distinct keypair per host keeps a
compromised runner secret scoped to one machine.

Required unless `enrolment` is set, and refused when it is: an enrolled
host is deployed by the pull, so it has no `deploy` account (see
`Enrolment`).
```

## Block 3 (above `export interface PullBootstrap {`)

```text
The record `ansible/tools/pull_bootstrap.py` builds from `main` at publish
time. The package does not carry a copy of it: the stack passes the record
it was given with the package, and `assertPullBootstrap` refuses anything
that is not exactly the shape the tool writes. It cannot tell whether a pin
is a commit of `main`: only the tool can, because `generate` refuses unless
HEAD is the tip of a freshly fetched `main` and `verify` refuses a pin that
is not an ancestor of it. A record that did not come from the tool, or that
`verify` has not accepted, is not known to name reviewed code.
```

## Block 4 (above `export interface Enrolment {`)

```text
What it takes to bring a new edge host under the pull at first boot.

The host's root account gets two `authorized_keys` lines, each restricted to
one command of the pull program: one applies, one checks. Their private
halves are the owner's to generate and hold; only the public halves are
stack config. The lines do nothing until the pull program exists, because a
`command=` that names a missing path fails closed.
```

## Block 5 (above `const AUTHORIZED_KEY_OPTIONS = 'restrict';`)

```text
Options on the host-level deploy key: `restrict`, the whole-set deny, with nothing added
back. No forced command here, by design: this key reaches every stack on the host, and
per-stack keys (with a `command=`) are added after first boot by provision_deploy_slot.py.
```

## Block 6 (above `const DEPLOY_SUDOERS = 'deploy ALL=(root) NOPASSWD: /usr/local/sbin/b...`)

```text
`deploy` gets no shell and no `docker` group (root-equivalent). Its one privileged action
is a root-owned wrapper named with **no wildcard**, since sudoers wildcards match spaces.
Argument validation is the wrapper's job.
```

## Block 7 (above `const OPENSSH_PUBLIC_KEY =`)

```text
OpenSSH public key, one line: type, base64 blob, optional comment. The type list is closed
rather than `[a-z0-9-]+` because the value is substituted into a `#cloud-config` document,
so the real check is whether it can end its line. Anchored with `^`/`$` without `m` (the
`\A`/`\z` equivalents): in JavaScript `$` matches only at the very end of the input, unlike
Python and Perl, whose `$` also accepts a newline just before the end. `[^\n\r]*` cannot
consume a newline, so a value ending in `\n` fails the match.
```

## Block 8 (above `export function assertDeployPublicKey(key: string): string {`)

```text
Rejects anything that is not a single-line OpenSSH public key. A newline would append
arbitrary cloud-config to user-data, which is never re-applied, so this fails closed.
Throwing here fails the preview, before anything is created.
```

## Block 9 (above `/**`)

```text
The pieces below are shared by the deploy-key document and the enrolment
document, so that neither can drift from the other. They are the text the
deploy-key document has always had, and `cloudInit.test.ts` holds that
document byte for byte against what `origin/main` rendered before this
change.
```

## Block 10 (above `export const ENROLMENT_PACKAGES = [`)

```text
Packages an enrolled host needs before the pull runs. `ansible/tools/test_pull_bootstrap.py`
holds this list equal to the two roles' lists. The engine is never here: the pinned,
hash-checked program installs it.
```

## Block 11 (above `function pgpPacketTags(bytes: Buffer): number[] {`)

```text
The type of every packet in a block's data, read by walking each packet's own
header and length to the next, so that the whole of the data is accounted for
and a packet is never skipped over.

Partial and indeterminate lengths belong to streamed data and not to a key, so
both are refused: with either, where the next packet starts could not be known
without trusting the data.
```

## Block 12 (above `export function assertPgpPublicKeyBlock(block: string): string {`)

```text
Refuses anything but an armoured OpenPGP **public** key block. The block lands in user-data,
so an allowlist of packets is checked: a secret key (tag 5 or 7) anywhere fails.
The walker is the only check; a maintained OpenPGP library is not a dependency.
```

## Block 13 (above `export function assertPullBootstrap(value: unknown): PullBootstrap {`)

```text
Refuses a bootstrap record that is not exactly what `pull_bootstrap.py` writes.

Each file's address must name the pin recorded beside it and the file's own
path, so a record cannot fetch a different commit's file than the one whose
hash it holds.
```

## Block 14 (above `export function renderEnrolmentScript(`)

```text
The shell script that brings a host under the pull, and the last `runcmd` entry.
Each file is checked against its SHA-256 first; the pull program is placed last, so
until then the command-restricted keys run nothing. No step installs an unlocked engine.
```

## Block 15 (above `if (typeof args.deployPublicKey === 'string') {`)

```text
Checked twice, and the eager half is the one that behaves well. In
practice this value is a plain string from stack config, and validating it
here throws from the constructor — the program stops with the message
above and nothing is created. Inside an `apply` the same throw surfaces
during resource serialization instead, which Pulumi reports as an
unhandled rejection attached to a different property's name. The apply is
kept for the case where a caller genuinely passes an `Output`.
```
