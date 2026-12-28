# branchleft_deploy.py

Narrative moved out of `branchleft_deploy.py` under the CMT-3 gate (comment
blocks of 11 lines or more). Each section is cited from a one-line pointer
in the code, by its heading.

## Module overview

Installed as /usr/local/sbin/branchleft-deploy and reachable from CI as the
deploy account's single sudo-permitted command. It is the whole of that
account's privilege, so it validates its own arguments rather than relying on
a sudoers pattern to do it -- a wildcard in a sudoers command matches spaces,
which makes any pattern-based restriction argument injection waiting to
happen.

Three rules it exists to enforce:

- **Only digest-pinned references.** A tag is a mutable pointer, so a stack
  deployed by tag has no answer to "what is running", and a restart months
  later can silently change the image. The refusal is here rather than in CI
  because CI is not the only caller.
- **The image file is not the secrets file.** This writes
  /etc/branchleft/<stack>.image.env and nothing else. Stack secrets live in
  /etc/branchleft/<stack>.env, which no automated path may rewrite; both are
  loaded by the systemd unit.
- **A restarted service has a health signal.** `docker compose up --wait`
  only reports a rollback-worthy failure for a service that declares a
  healthcheck; without one a crash loop is transiently `running`, so a bad
  deploy is not detected below at all. A gap this script does not already
  know about (`KNOWN_UNHEALTHCHECKED_SERVICES`) refuses the deploy rather
  than restart into a rollback that cannot fire; a known one only warns.

On a failed restart, the previous digest is restored and the unit restarted
again only when the pinned image's own container did not come up -- so a
deploy whose image genuinely will not run leaves the host on the last image
that worked rather than on a file describing one that does not. A failed
restart whose pinned image _did_ come up (some other service's healthcheck
is what tripped `--wait`) leaves the pin alone and fails loudly instead:
rewriting it would restart the whole stack onto an older image over a
failure the image was not responsible for, which is not reversible for a
stack whose data does not survive that cleanly. The health-signal refusal
above is a separate, earlier exception: it fires before any of this, so the
stack is left running whatever it already was.

Two calling conventions, and the difference between them is which principal
chooses the stack:

    branchleft-deploy <stack> <image@sha256:...>

The unscoped form. The caller names any stack on the host, so possession of
a key that can reach it is authority over every stack on that host. It is
what the platform's own repositories use.

    branchleft-deploy --slot <stack>            # image read from stdin

The scoped form. The stack name is not an argument the caller supplies: it
is fixed in the `command=` of the authorized_keys entry the presented key
authenticated against, which only root can write
(`provision_deploy_slot.py`). The caller supplies the image and nothing
else, so a key issued for one stack cannot address another, and there is no
name for this script to cross-check because there is no name from the
caller to distrust.

The image arrives on stdin rather than in SSH_ORIGINAL_COMMAND because a
forced command discards the client's argv, leaving those two as the only
channels. Carrying it in the environment would need sudo's env_reset opened
for that variable, which means editing the sudoers grant on every live host
in order to add a control; stdin needs no change to any privileged file,
and does not leave a caller-controlled string in a root process's
environment where a later reader could find it.

## DEPLOY_LOCK_TIMEOUT

Bounded against what the lock actually wraps, not a round number: the
guarded sequence runs `systemctl restart` on a `Type=oneshot` unit whose
`TimeoutStartSec=600` (branchleft-compose@.service) makes that single call
block for up to ten minutes on a legitimate slow pull-plus-health-wait, and
a failed restart's rollback path runs a _second_ such restart under the
same lock acquisition -- so a single ordinary (non-buggy) deploy that fails
once and rolls back can legitimately hold this lock for close to 2x600s.
1260s is that worst case (1200s) plus a margin for the discriminator
`docker ps` call and the `logger` call that sit between the two restarts.
Anything shorter would report a slow-but-healthy holder as if it had hung,
which is the false-positive this timeout exists to avoid, not to produce.

## stack_deploy_lock

Scoped per (host, stack) rather than per host or globally: `config_dir` is
already host-local (`/etc/branchleft` on that machine alone), and the lock
file lives inside it named for this stack, so two deploys to _different_
stacks on the same host never contend -- the routine case on the edge
host, where per-tenant image bumps are frequent and unrelated to each
other. A global lock would serialise those for no reason; a lock scoped
any wider than one stack would fix nothing the issue actually reported,
which was one stack's own pin being interleaved.

`flock(2)` is the primitive, not a PID file or a marker this code writes
and checks: the lock lives in the kernel against the open file
description, not in the file's bytes, so it is released the moment every
fd referencing it closes -- on a clean exit, an uncaught exception, or a
signal including SIGKILL, with no cleanup code of this process's own
needing to run for that to happen. It is also not persisted across a
reboot: the lock file itself (empty, just a namespace to flock against)
can survive one, but the lock state is in-kernel and gone with it, so a
host that rebooted mid-deploy comes back with no lock held by anyone --
never a wedged one waiting to be cleared by hand.

Held-lock behaviour is a bounded wait, not an immediate failure or an
indefinite block: polls for up to `timeout` seconds (default
`DEPLOY_LOCK_TIMEOUT`, sized against the restart unit's own
`TimeoutStartSec` -- see that constant's comment) using non-blocking
`flock` attempts rather than a single blocking call, so the caller sees
the reason precisely instead of the wait itself, and can still be given a
deterministic clock and sleep for testing. An ordinary overlap (two
deploys landing moments apart, or one deploy's own legitimate slow pull
and health-wait) quietly clears within that window; the operator only
sees a message at all once contention has outlasted the whole of it --
which the message below does not read as evidence of a hang, because at
a timeout sized for the slowest legitimate case, an alive-but-slow holder
is at least as likely as a genuinely stuck one.

## strip_yaml_comments

Trailing comments are cut as well as whole lines:

```yaml
image: foo@sha256:... # was ${IMAGE}
```

Otherwise that line reads as a live pin reference while the service below it
runs a hardcoded digest, which is exactly the state being guarded against.

Quoting is not tracked. The only question asked of the result is whether an
IMAGE reference is live configuration or commentary, and a `#` inside a
quoted scalar ahead of one would be pathological in a Compose file.

## ComposeParseError

The parser below is a regex over indentation, not a YAML parse, so a shape
it does not recognise -- a YAML anchor on the service header, an inline
mapping, a different nesting depth -- looks identical to "this service has
no healthcheck key yet". Raising rather than skipping keeps that ambiguity
from being read as a clean bill of health; `deploy()` below treats it as
"could not determine" rather than "found a gap", which is the only choice
that does not risk refusing a deploy the Compose file itself would start
without any trouble.

## healthcheck_states

Regex rather than a YAML parse to keep this module stdlib-only, matching how
the image-pin half above reads the same files. Module-level, like
`resolves_image_from_env`, so the repository-wide contract test for the
stacks this repository commits and the deploy-time check below for whatever
stack is about to be restarted -- committed here or not -- cannot drift into
disagreeing about what a health signal is.

Shapes it cannot classify raise `ComposeParseError`. The one gap it cannot
raise on is a top-level key it fails to recognise at all, which would end
the `services:` section early and leave the rest of the file unread.

## health_signal_gaps

`refused` is empty exactly when the deploy should proceed with no gap this
script does not already know about; anything in it is new since the last
review of `KNOWN_UNHEALTHCHECKED_SERVICES` and stops the deploy. `warned`
lists the accepted gaps so a deploy that proceeds still says so, loudly,
every time.

Propagates `ComposeParseError` rather than swallowing it: `deploy()` below
is the one that decides a shape this cannot read is reported as "could not
determine" rather than as a gap.

## pinned_image_is_up

This is the discriminator a rollback decision needs and the restart's exit
code alone cannot give: `systemctl restart` reports one bit for the whole
stack, so a `docker compose up -d --wait` that times out on one service's
healthcheck looks identical to one where the pinned image itself never
started. Filtering `docker ps` by the compose project label and the exact
image reference finds the specific container this pin is responsible for
without needing to parse the compose file for which service name owns
it -- the same reference this script already validated and wrote is what
Compose reports back verbatim as that container's image.

The check then reads each container's machine fields with one
`docker inspect` (state status and health), rather than matching the
human status text from `docker ps`. A good state is accepted, not a bad
word listed: up means every container is `running` and its health is
`none`, `starting` or `healthy`. Any other state (`paused`, `dead`,
`restarting`, `exited`, `created`, `removing`) and any health word not
on that list, including `unhealthy`, is not up, so a state the check
does not name cannot keep a failed pin in place.

`--all` is required, not cosmetic: a container whose image never came up
at all -- the case that should still trigger a rollback -- exited before
this runs and would otherwise not appear, reading as "no evidence against
the image" instead of the evidence it actually is.

Returns `None`, not `False`, when the check itself could not be run --
`docker` missing, the daemon unreachable, an unexpected filter error, a
container that vanished between the `docker ps` and the `docker inspect`,
or an inspect reply that does not match the containers listed.
Callers must not treat the two the same: `False` is positive evidence the
image is at fault, grounds to roll back a pin nothing else can safely
undo; `None` is no evidence at all, and guessing "at fault" from an
absence of information is exactly the conflation this function exists to
remove.

## deploy() rollback decision

"The restart failed" and "the new image is why" are not the same fact:
`docker compose up -d --wait` fails the whole restart if any service's
healthcheck does not pass in time, including one that has nothing to do
with the image this call pinned. Rewriting the pin back to `previous`
restarts every container in the stack onto an older image, which is not
reversible for one whose data survives no such restart cleanly -- a
database that already upgraded its on-disk format under the new image
cannot be talked back down. So a rollback only happens on positive
evidence the pinned image itself is the problem; anything else fails
loudly with the pin left exactly as this call wrote it, for an operator
to resolve deliberately rather than have it guessed at.

## verify_attestation and ATTESTED_IMAGES

An image this host deploys is checked for its build attestation before the
lock, the pin write or any restart. `ATTESTED_IMAGES` is the register: each
attested image name and the one workflow whose attestation it must carry. The
repository the attestation must come from is the one that owns that workflow
(`attested_repo`, the first two parts of the signer path): `branchLeft/ghost-platform`
for the tenant, portal and Percona images, `branchLeft/website` for the website image.
A register signer that is not `owner/repo/.github/workflows/<file>` stops the deploy
rather than being checked against a guessed repository. The check runs `VERIFIER`,
the host copy of ghost-platform's `scripts/verify-image-attestation.sh`, always with
`--bundle-from-oci`, and any non-zero exit refuses the deploy.

It fails closed. A missing verifier, an unknown digest, an unsigned image and
an image signed by another workflow are all refused, and each refusal leaves
the pin file and the running stack as they were. There is no argument,
environment variable or stack setting that skips it.

An image name outside the register is refused, not passed unverified, unless
`UNATTESTED_STACK_IMAGES` names it for that stack. That table is the reviewed
exemption list: each stack that pins through this wrapper today, with the image
names it runs that no workflow attests yet, its own and its third-party sidecars
(`publicpress-website`, `edge`, `db`, `control-plane`, `mail-spool`). `dbt1` and `website` are not listed: their images, percona-server and
website, are in the register, so they are verified. It is keyed by stack as well as by name, so an exemption
does not open the other stacks: a tenant slot key cannot pin the edge image, and
cannot pin `attacker.example/evil@sha256:...`. A registered image deploys on any
stack (the register holds `ghcr.io/branchleft/ghost-tenant`,
`ghcr.io/branchleft/portal-apps`, `ghcr.io/branchleft/percona-server`, the
database image of `db-t1`, signed by the Percona image workflow, and
`ghcr.io/branchleft/mysqld-exporter`, the `db` stack's exporter sidecar, signed by
`mysqld-exporter-image.yml`, `ghcr.io/branchleft/website`, signed by `branchLeft/website`'s `ci.yml`, and
`ghcr.io/branchleft/activitypub` and `ghcr.io/branchleft/activitypub-migrate`, both signed by `activitypub-image.yml`).
Exempt images skip the verifier; adding an entry is a reviewed diff, and the way to remove one is to register the image
in `ATTESTED_IMAGES`. A new stack or image is refused until one of the two tables
names it. This holds for every image a stack's Compose files name, not only the pin
(`verify_compose_images`, below).

The register is looked up by registry host and path alone (`attested_name`). A
tag or a registry port on the reference is a spelling, not another image: the
host pulls the digest, so `name:tag@sha256:...` and `host:443/name@sha256:...`
are verified exactly as `name@sha256:...` is, and the verifier is given the
register name and the digest.

The rollback restore is not re-verified. It returns to the pin that last ran,
and blocking it could leave the host with nothing running.

The vendored copy is pinned by sha256 in `test_branchleft_deploy.py`. Change
the copy and that constant in one change, and take the bytes only from
ghost-platform's script.

## verify_compose_images

The image on the command line is one of the images a stack runs. A Compose file
can also name sidecars (an exporter, a database next to an app), and before this
check they deployed unverified: the default deny above covered one reference per
deploy. `deploy()` now asks Compose for the stack's model after the pin is
verified and holds every other image to the same rule, before the lock, the pin
write and any restart.

**Compose reads the files, not this program.** `render_compose` runs, in the
stack directory and as the unit does (no `-f`, so Compose finds `compose.yml`,
`compose.override.yml` and a project `.env` itself):

```
/usr/bin/docker compose --profile '*' config --format json --no-interpolate
```

and parses the JSON it prints. An earlier version of this check read the YAML
with a hand-written line reader; review found seven bypasses of it (a hidden
`include`, a pin counted across files, an indented override, an image mount
through an anchor), each a shape of YAML that Compose reads one way and a line
grammar another. YAML is not a language to re-implement, so this check has no
reader of its own. A pinned PyYAML was rejected too: it is still a second reader
that is not Compose (it does not follow `include`), it would have to be installed
for the system `python3` on every host, and a gate that failed to import would
stop every deploy. CI uses PyYAML only to stand in for the render in unit tests.

`--no-interpolate` leaves `${...}` as written. Nothing is substituted, so no
value from the stack environment is read, printed or needed, and a variable
that is unset does not stop the render. `--profile '*'` includes services behind
a profile. The process gets a fixed environment (`PATH`, `HOME`, `LC_ALL`) and no
stdin, so a `COMPOSE_FILE` or `COMPOSE_PROFILES` in the caller's environment
cannot change what is read; a project `.env` in the stack directory still is, as
it is for the unit. A 60 second timeout bounds it. Its output is parsed in memory
and never written, logged or put in a message: the model can hold inline values.

What counts as an image: the `image:` of every service in the rendered model.
Each must be one of:

- the pin, `${IMAGE}` or `${IMAGE:?message}` as `--no-interpolate` leaves it, or
  the pin's own reference, already verified. At least one service must be the pin;
- a literal, digest-pinned reference, which goes through `verify_attestation` for
  this stack: verified if registered, logged as unattested by exemption if
  `UNATTESTED_STACK_IMAGES` names it for this stack, refused otherwise. A
  reference named by several services is verified once.

Nothing else. A tag-only or bare name is refused (an attestation is of a digest),
and so is any other `$`: reproducing Compose's substitution here would be a second,
drifting reader. Every reference is checked for shape before the first verifier runs.

Fail closed. The walker (`model_images`) refuses what it cannot account for: a
failed or timed-out Compose, a missing `docker`, output that is not one JSON
object; a top-level key other than `name`, `services`, `networks`, `volumes`,
`secrets`, `configs` or `x-*` (so `models` and any key a newer Compose adds refuse
until a reviewer teaches the walker); a service with `build`, `extends`, `provider`
or `models`, or with no `image:`; and a mapping with `type: image` anywhere inside
a service, because a volume of that type runs an image no `image:` key names.

The `${IMAGE}` wiring text check on `compose.yml` itself (`resolves_image_from_env`)
is unchanged and still runs first.

**Sidecars and the exemption list.** Four sidecars run beside a pin in the committed
stacks. Three are third-party, and each is named for its own stack in
`UNATTESTED_STACK_IMAGES` because no workflow here signs it:
`docker.io/crowdsecurity/crowdsec` (edge), and `docker.io/library/postgres` and
`ghcr.io/zitadel/zitadel` (control-plane). The fourth, the `db` stack's exporter, is
`ghcr.io/branchleft/mysqld-exporter`: it is in `ATTESTED_IMAGES`, signed by
ghost-platform's `mysqld-exporter-image.yml`, and verified like any registered
sidecar. The tests render every committed stack and prove it verifies with the shipped
lists, and that a sidecar not named for its stack is refused.

**Registry port.** A port is a spelling only on a registry host, a dotted name or
`localhost`. On a Docker Hub namespace, `prom:5000/mysqld-exporter` is another
registry named `prom`, so the port stays in the name and matches no table entry.

Not covered by this image check: a `COMPOSE_PROFILES` set in
`/etc/branchleft/<stack>.env` (`COMPOSE_FILE` there is refused, see
"refuse_nextcloud_target"); what a
Compose file's image does once running; and the gap between this read and the
unit's own. The files are read here, and `docker compose up` reads them again at
start. They are root-owned, so closing the gap needs a second writer. It could be
closed by having the unit start from the bytes checked (a private copy passed with
`-f`), which changes the unit and the sudoers surface and so is not done here.

### The verifier runs with no credential

`verify_attestation` runs the verifier with a fixed environment, `verifier_env()`,
and nothing inherited from the host. `PATH` names the pinned gh directory and
then `/usr/bin:/bin`. `HOME`, `GH_CONFIG_DIR` and `XDG_CONFIG_HOME` point at an
empty, root-only directory, so root's own `~/.config/gh` cannot become an
ambient credential. Neither `GH_TOKEN` nor `GITHUB_TOKEN` is passed, whatever
the host holds. `DOCKER_CONFIG` is passed, and names the registry read key's
directory (next section). `test_branchleft_deploy.py` pins the exact dictionary.

The design is fail-closed. The host holds no GitHub API credential; it holds a
registry read key, reached only through `DOCKER_CONFIG`. A registered
image is deployed only when gh verifies its attestation with no API credential.
When gh says it needs a credential, the deploy is refused with "the host verifier needs
GitHub credentials this host does not hold; the deploy is refused". Nothing in
the code falls back to an unverified deploy.

### The registry read key

A private image's attestation is read from the registry, so the host needs a
key the registry accepts. The key is a classic token with only `read:packages`,
owned by a reader account, kept as a docker config in
`/etc/branchleft/registry/docker/config.json` (directory `root:root` 0700, file
`root:root` 0600), with an auth entry for `ghcr.io` and for no other registry.
The owner places it. Nothing in this repository writes, fetches or prints it.

Three things name that one directory, and
`test_the_registry_key_directory_is_one_path_in_wrapper_unit_and_role` holds
them to one path:

- `REGISTRY_DOCKER_CONFIG` in `branchleft_deploy.py`, handed to the verifier as
  `DOCKER_CONFIG` in `verifier_env()`.
- `Environment=DOCKER_CONFIG=...` in `branchleft-compose@.service`, for the pull.
- `deploy_verifier_registry_docker_dir` in the `deploy_verifier` role, which
  only checks the directory and the file (modes, owner, one registry, no
  credential helper) and refuses a wrong one. It is applied on `app1`, `db1`,
  `dbt1`, `edge1` and `ops1`.

An absent directory is anonymous access. The verifier and the pull still work
for a public image, and the role reports the absence without refusing. When the
registry will not serve a registered image (its words: unauthorised, denied,
authentication required), `verify_attestation` refuses before the lock, the
compose read and the pin write, and the message names the registry read key and
its directory. A refusal for any other reason keeps the "is not attested by"
message. gh's login refusal outranks both.

**gh's local token gate, and the placeholder.** gh refuses to start without a
non-empty token (`gh auth login`), even on `--bundle-from-oci`, where it makes no
GitHub API call. Observed on a hosted runner (gh 2.103.3, every token variable
unset, no gh credentials file), in
[ghost-platform run 42427972700](https://github.com/branchLeft/ghost-platform/actions/runs/42427972700)
without a token (gh stopped in about 0.03 s with "verification needs a GitHub
token") and
[run 42428728854](https://github.com/branchLeft/ghost-platform/actions/runs/42428728854)
with `GH_TOKEN` set to the literal `placeholder-not-a-credential`: the real tenant
digest verified, a forged control was refused for its identity, and a `GH_DEBUG=api`
log showed 22 requests, all to `tuf-repo-cdn.sigstore.dev` and `tuf-repo.github.com`,
none to `api.github.com`, and no `Authorization` header. So on this path gh's gate
needs only a non-empty value.

`branchleft-verify-image` therefore sets `GH_TOKEN` to that fixed constant, for its
gh call only, when `--bundle-from-oci` is given and neither `GH_TOKEN` nor
`GITHUB_TOKEN` holds a value. A real token already set is left alone. Without
`--bundle-from-oci` gh needs the API and a real token, so the verifier refuses there
with a message that names the two variables and sets no placeholder. The constant is
not a credential and is never printed, read from a file or read from a credential
store. `verifier_env()` still carries no token, and the placeholder is added inside
the verifier, so the wrapper's pinned environment is unchanged.

The honest limit: this shows gh's local gate is satisfied, not that the host is
authenticated to GitHub's API. Verification is cryptographic, against the Sigstore trust root (TUF)
and the signer identity, digest and `refs/heads/main`, and is not account-based.
**A host credential is still not the fallback**: if the placeholder stops working,
the registered deploys stay refused and the next step is a tokenless sigstore
verifier. gh writes its TUF cache and a device id under the verifier's `HOME`
(`.cache/gh`, `.local/state/gh`) and no `config.yml` or `hosts.yml`, so the role's
credential-file refusal does not trip on a second apply; the directory is empty only
until the first check.

### Offline attestation verification

A host with no outbound access cannot read an attestation from the registry or fetch the Sigstore
trust root, so `--bundle-from-oci` cannot work there. On such a host the
bundle travels with the delivery and nothing is fetched.

**The mode is the host's, not the caller's.** `verify_attestation` verifies offline when
`OFFLINE_TRUSTED_ROOT` exists, and then only offline: a missing or refused bundle is a refusal, never
a fall back to the registry. Without that file the path above is unchanged. No argument, environment
variable or stack setting selects either. The `deploy_verifier` role installs the file when its
`deploy_verifier_offline` is true (default false, and no host sets it yet).

**The trust root is not delivered.** A bundle and a root from one carrier prove nothing about that
carrier, so the root is a reviewed file in the role, pinned by sha256 (`trusted_root.jsonl`,
`deploy_verifier_trusted_root_sha256`) and refreshed by a change to both, from
`gh attestation trusted-root`. The cost is that a Sigstore root rotation needs that change before a
newly signed bundle verifies; an older bundle keeps verifying, because the root keeps each key's
validity window.

**What the delivery stages.** One directory per image digest under `OFFLINE_STAGING_DIR`
(`/var/lib/branchleft/attestations/<64 hex>/`), holding `manifest.json`, the image's manifest, and
`bundle.jsonl`, its attestation (`gh attestation download` writes it). The manifest's sha256 is the
image digest, so the wrapper holds the file to the digest in the reference, and gh verifies the
bundle's subject against the same file. That is how an image is verified with no registry: the
artifact gh checks is the manifest, not an `oci://` reference. Whatever stages the files is outside
this module; a file written by any account but root is refused.

**What is checked, before the lock, the pin write and any restart.** Every directory and file is root's
and not group or world writable; the files are regular, singly linked, non-empty and under 4 MiB, opened
without following a link or blocking on a FIFO; the manifest hashes to the digest. The bytes read are
copied into a private directory and gh reads the copies, so nothing changes between check and use. gh then
verifies the repository that owns the signing workflow (`attested_repo`), the signing workflow from `ATTESTED_IMAGES`, `refs/heads/main`, the OIDC issuer
and a hosted runner, exactly as the online verifier does. Its environment is the online one without
`DOCKER_CONFIG`: no registry key and no GitHub credential.

**What it does not settle.** Whether `docker load` keeps the manifest digest on the target host's image
store is a fact of that host and is recorded from a live run there, not here. This module checks the
digest the deploy is given; it does not read the digest of the image a load produced.

### Installing the verifier and gh

The `deploy_verifier` role installs the verifier from its `files/` (`ansible/roles/deploy_verifier/files/branchleft-verify-image.py`), and
the gh release named in its `vars/main.yml`, with its tarball digest checked at
download. The role is applied on `edge1`, `app1`, `ops1` and `db1`, before the
first role that runs this wrapper. A host whose wrapper came from the hand-run
`30-install-deploy-tooling.sh` and not from a role has no verifier until the
role runs there. Such a host refuses every registered image and still deploys
unregistered ones.

### Live checks, in order, after the apply

The apply downloads gh from github.com, so each wrapper host must reach GitHub
at apply. The first check gates the rest.

1. `gh --version` on each host shows 2.103.3.
2. `branchleft-verify-image` on `app1`, with the fixed environment and no
   token, accepts `ghcr.io/branchleft/ghost-tenant@sha256:0d8ddc21a9e51237e1d709614973f7b418d9a0c69e0933e4301281ee90481ae4`.
   If it refuses for want of a credential, stop: the placeholder above is not working.
3. The same verifier refuses a locally built, unsigned image of the same name.
4. Repeat 2 and 3 on `ops1`, `edge1` and `db1`.

Until check 2 passes, a tenant deploy that lands is refused, which is the
intended failure.

## refuse_nextcloud_target

Nextcloud shares a host with deployed stacks and is not a deploy target. The unit's
`docker compose up --remove-orphans`, run under Nextcloud's project name, would
remove its containers; a stack naming one of its volumes would mount its data. The
refusal runs first in `deploy()`, before the attestation check, the lock, the pin
write and any restart.

It refuses:

- a stack called by Nextcloud's project name;
- any `COMPOSE_*` variable other than `COMPOSE_PROFILES` in
  `/etc/branchleft/<stack>.env`, which the unit reads and a render in the stack
  directory does not (`COMPOSE_PROJECT_NAME`, `COMPOSE_FILE`, `COMPOSE_ENV_FILES`),
  and an environment file that cannot be read;
- a Nextcloud project or volume name, or a `container:` reference to a Nextcloud
  container, in any key or string of the model Compose renders for the stack.

Compose does the reading, so `compose.yaml` taking precedence over `compose.yml`,
override files, `include:` and a project `.env` are seen as the unit sees them. Two
renders are walked. The interpolated one gets the unit's environment (the pin, then
the stack's file): without it Compose prints `name: ${P}` as the project `p`. It
drops a volume that nothing mounts, which the `--no-interpolate` render keeps.

The interpolated model holds secrets. It is parsed in memory, never logged, and a
refusal prints only the matched name. A render that fails refuses the deploy.

Not covered: systemd's backslash and quote-joining rules in the environment file,
which `read_env_file` does not reproduce; and a bind mount of a directory above
Nextcloud's volumes, which names none of them.

## LOCK_TIMEOUT_ENV_VAR

Not a new argv flag: the two calling conventions above are validated by
exact argv length precisely so the sudoers grant can name this binary with
no wildcard (see the module docstring) -- adding a `--lock-timeout` flag
would widen that shape for every caller, including the CI deploy account,
for a knob only an operator diagnosing contention needs. An environment
variable read here instead reaches a direct invocation (an operator running
this script by hand, as the RUNBOOK does) with zero change to argv parsing.
It does NOT reach the CI deploy account's sudo invocation: sudo's env_reset
strips it unless the sudoers drop-in adds it to env_keep, which is a
separate, deliberate change to a privileged file, not a side effect of
this one.

## Journal line

A deploy that raises `DeployError` is also written to the host's journal, as one line under the
tag `branchleft-deploy`: the stack name, the word `refused`, and the error's own text (the same
words as stderr). A caller that hides the wrapper's output, such as the `tenant_compose` role
(whose secret check requires `no_log`), points the operator at it:

    journalctl -t branchleft-deploy -n 20 --no-pager

The line holds no secret: the error text names the image reference and the signing
workflow, which are public. Logging is best effort and never changes the exit status, so a host
with no `logger` still refuses the same way. A successful deploy and a usage error write no line.

## Restart diagnosis

When `systemctl restart branchleft-compose@<stack>` fails, the only account of why is the host
journal, and CI receives only this script's stderr: a failed tenant deploy used to read "restart
failed; rolled back" with no cause, and no agent can log in to read one. Straight after the failed
restart, before the rollback restarts the unit and moves its status on, `restart_diagnosis` runs
`systemctl status`, `journalctl -u <unit> -n 120` and `docker compose -f <stack>/compose.yml config
--quiet`, and prints them to stderr as one labelled block, which the deploy account's ssh session
returns to the CI log. The Compose check is validation only: `--quiet` prints nothing on success, and
without it `config` would print the resolved file with its environment values. It runs with the
unit's environment (the pin, then `/etc/branchleft/<stack>.env`), so an unset required variable is
named rather than reported as a missing pin. Its exit status is printed first.

The log is public, so every line goes through `redact_diagnostic_line` first. It redacts, in order:
private-key blocks, authorization and cookie headers, bearer/basic/token credentials, credentials in
URLs, known token shapes (GitHub, AWS, Slack, JWT), any field or flag whose name says secret, password,
token, key, auth or session, then every other `NAME=value` assignment (the unit's environment) except
exit facts (`code`, `status`, `signal`, `result` with a short plain value), and finally any unbroken
32-character token that mixes letters and digits. The inner text of docker's own logfmt `msg=` and
`error=` fields is kept, with its assignments redacted, because that message is the diagnosis. An
image digest after `sha256:` is kept: it is public and is the thing being diagnosed. A line starting
`::` would be read by the runner as a workflow command, so `::` is broken up.

On top of the pattern rules, a line carrying any value of at least 8 characters from the stack's env
file is replaced whole. A bare value that no name introduces cannot be matched by a pattern, so it is
matched by the value itself. Shorter values are not matched as text, since a one-character value would
blank the log; they are still caught when their line names them as an assignment. If the env file
exists but cannot be read, nothing is printed, because its values could not be kept out of the log.

The block is bounded: 30 status lines, 120 journal lines, 40 Compose lines, 400 characters a line, 8 KiB
in all, keeping the end, where the failure is. Reading is best effort: a missing `journalctl`, a timeout or an empty
journal prints nothing and changes neither the exit status nor the rollback. A rollback that also
fails is not diagnosed a second time; its lines follow the first in the same journal.

The redaction is a deny list on a log that is read by strangers, so a new kind of secret-shaped line
is added to `RedactionTests.SECRET_LINES`, which fails on a leak and, in
`test_the_redaction_test_is_sensitive_to_the_redactor`, on a redactor that does nothing.

## Comments moved from the program

Each was a comment above the line its heading names. They live here because a fresh host's plan shows the
program whole, and that plan has a size limit (`ansible/checks/test_plan_output_size.py`).

### STACK_NAME

Deliberately narrower than the character set systemd would accept in an
instance name: this value is interpolated into a unit name and a filesystem
path, and every character outside this set is one that would have to be
reasoned about twice.

### VERIFIER

The host's copy of ghost-platform's scripts/verify-image-attestation.sh,
installed by the deploy_verifier role. A pinned digest in test_branchleft_deploy.py
holds the copy to this repo's file; ghost-platform's script carries the same change.

### control-plane sidecars

The control-plane stack's database and identity provider are third-party sidecars beside its
registered portal-apps image. No workflow here signs either.

### mail-spool exemption

The spool stack pins mailgun-shim, which no workflow attests yet. Remove this row
when the image is registered in ATTESTED_IMAGES (a signing workflow for it exists).

### VERIFIER_GH_DIR

The directory the pinned gh binary is installed into, by the deploy_verifier
role, and the empty root-only directory the verifier's gh reads its config from.
Neither is on the general PATH, and the home is empty so that root's own
~/.config/gh cannot become an ambient credential for the check.

### OFFLINE_TRUSTED_ROOT

Offline verification for a host with no outbound access. The trusted root is placed from a reviewed
file, never delivered with an image; where it exists there is no registry fallback. See branchleft_deploy.md.

### _NEEDS_LOGIN

gh's own words when it holds no credential: its refusal always names the login command. The
verifier passes gh's stderr on, so this is read from there.

### REGISTRY_DOCKER_CONFIG

The registry read key's docker config directory, placed by the owner and checked by the
deploy_verifier role. branchleft-compose@.service sets DOCKER_CONFIG to the same path for its
pull. An absent directory is anonymous access. See branchleft_deploy.md, "The registry read key".

### _REGISTRY_REFUSED

What a registry says to a client it will not serve, in the wording gh passes on (UNAUTHORIZED,
DENIED, "unauthorised"). Whole words only, so a digest or a status number cannot match.

### Registry port in a name

A port is a spelling only on a registry host (a dotted name or localhost). On a
Docker Hub namespace such as `prom`, `prom:5000/x` is another registry named
`prom`, so the port stays in the name and matches no table entry.

### THIRD_PARTY_IMAGES

The third-party images this host is delivered by push and checks by digest. The deploy_tooling
role renders them on the host from ansible/checks/third_party_images.yml: this host's rows with
route push and check digest, as {"images": [{"image": "<name>@sha256:<digest>"}, ...]}.

### An empty assignment

An empty assignment is not a pin. Returning "" would make the
rollback below restore a file the unit then refuses to start
from, while reporting that it had recovered.

### IMAGE_FALLBACK_REFERENCE

The fail-open forms, matched so a caller can name them rather than reporting
the far more confusing "does not resolve its image from ${IMAGE}" about a file
that visibly mentions IMAGE on the `image:` line.

### ABSENT, DECLARED, DISABLED

The three states a service can be in, kept apart because "no healthcheck key"
and "healthcheck key that turns the probe off" mean opposite things for a
service whose image ships its own.

### _TOP_LEVEL_KEY

A top-level mapping key: column 0, so `services:` is told from a key nested
under it. Quoted and space-before-colon spellings are matched because YAML
accepts them and a `services:` this missed would end the section early,
leaving the rest of the file unread.

### _SERVICE_INDENT

A service name under `services:`, at Compose's two-space nesting. Matched at
a fixed indent rather than by name so a service added at the wrong depth --
which Compose would not read as a service at all -- is not silently counted
as one that has a healthcheck.

### _HEALTHCHECK_INDENT

The healthcheck key of a service, with whatever follows it on the same line:
`healthcheck: {disable: true}` is a declaration that switches the check off,
and reads as one that turns it on unless the inline value is looked at.

### _HEALTHCHECK_DISABLED

The two ways Compose switches a healthcheck off. Both leave the `healthcheck:`
key in place, so a check for the key alone reads either as a declared probe --
and for a service whose image supplies one, `disable: true` is what removes
the only probe it has.

### Rendered images

Every image a stack runs is checked, not only the one passed on the command
line. The images are read from Docker Compose's own rendering of the stack, not
from a reader of this program's own. See branchleft_deploy.md,
"verify_compose_images".

### COMPOSE_RENDER_ARGV

As the unit runs it, asking for the model as JSON. `--profile '*'` keeps profiled services;
`--no-interpolate` leaves `${IMAGE}` unsubstituted, so no secret is read or printed.

### MODEL_TOP_LEVEL_KEYS

What the rendered model may carry at its top level. `models` and anything new
pull artifacts this program does not know to look at, so they refuse.

### DIAGNOSIS_MIN_SECRET_VALUE

Shorter values are not matched as text: a one-character value would blank most of the log.
Those are still caught when their line names the key, by the assignment rule below.

### NEXTCLOUD_PROJECTS

Nextcloud shares ops1 and is not a deploy target. These are its compose project
and volume names as hetzner/nextcloud1/stack/compose.yml declares them, and
test_branchleft_deploy.py holds them to that file. Docker prefixes a named
volume with its project, so both forms are refused.

### NEXTCLOUD_REFERENCE

A whole Nextcloud name, or a `container:` reference to one of its containers, which
mounts its volumes (`volumes_from`) or joins its namespaces without naming them.

### Both renders

Both renders: only the resolved one has the names the unit will use, and only
the unresolved one keeps a volume that is declared and not yet mounted.

### The Compose file must read the pin

A validated digest that the Compose file never reads is a pin in name
only: the stack would run whatever tag it hardcodes while this reports
success. The digest-pinning property only exists if the substitution is
actually wired up, so it is checked rather than assumed.

### Healthcheck before any change

`up --wait` rolls back only a service with a healthcheck; without one a crash loop reports success.
Checked before any filesystem or systemd change, so a refusal leaves the stack running.

### A Compose file this program cannot classify

A parser limitation is not a property of the stack: the regex reads
a narrower shape than Compose's own YAML grammar, so a file this
cannot classify may still start cleanly. Refusing the deploy over
that would be an outage the stack itself never had.

### Nothing to roll back to

Nothing to roll back to, and a restart would fail by construction (no leading dash on the pin file).
The unit has no ExecStop, so earlier containers may still be up: do not assert the stack is down.

### The rollback's own outcome

The rollback's own outcome decides what this reports. Asserting a
recovery that did not happen is worse than reporting the original
failure: it tells the caller the host is serving on last-known-good
while it is down, which is the state nobody investigates.

### No ExecStop

The unit carries no ExecStop, so `docker compose down` never fires
here regardless of this restart's exit code -- whatever the most
recent `up -d --wait` attempt started is still running, healthy or
not.

### SLOT_STDIN_LIMIT

Generous next to a reference that cannot exceed a few hundred bytes, and
small enough that a caller piping something else entirely is refused rather
than read into memory. The read asks for one byte more so "at the limit" and
"truncated at the limit" are distinguishable.

### ATTESTED_IMAGES

Each image this host verifies, mapped to the one workflow whose attestation it must carry on
refs/heads/main. An absent image is refused unless UNATTESTED_STACK_IMAGES names it. Adding one is a reviewed diff.

### _SIGNER

A register signer is `owner/repo/.github/workflows/<file>`; the first two parts are
the repository the attestation must come from.

### The name given to the verifier

The verifier takes registry/name@digest only, so it is given the register
name and the digest, however the image was spelled.

### COMPOSE_RENDER_ENV

Nothing is inherited. No COMPOSE_* variable of the caller can change which file
is read, and Compose needs neither the daemon nor the network to render.

### _MESSAGE_KEYS

logfmt fields of docker's own errors: the message is the diagnosis, so its inner assignments
are redacted rather than the whole value.

### Verified first

Before the lock, the compose read, the pin write and any restart: a
refusal here leaves the pin file and the running stack exactly as they were.

### The other images

The pin was verified above; every other image the stack runs is verified
here, still before the lock, the pin write and any restart.

### IMAGE_REF

Registry host and path, an optional tag, and a mandatory sha256 digest.
`\A`/`\Z` not `^`/`$`: `$` also matches before a trailing newline.

### Diagnosis before the rollback

Before the rollback restarts the unit and the status moves on.
Any failure here, a closed stderr (BrokenPipeError) included, must not stop the rollback.

### The name before the read

Ahead of the read, which blocks until the caller closes the
channel: a rejected stack name should not first wait on input it
is never going to use.
