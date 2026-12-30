# ansible/tools

This folder holds `pull_bootstrap.py`, `seed_host_inputs.py`, the three demo1 bootstrap guards
(described after them) and `carry_broker_release.py` (the last section). The narrative of the first two lived in the module docstrings until
the CMT-3 gate required it cut below 11 lines; the constraints they stated are kept here in full.

## pull_bootstrap.py: the bootstrap record

Build and check the bootstrap record that a new host's first-boot document is made from.

A new host fetches three files of this repository over HTTPS and checks each against a SHA-256
before it runs anything: the pull program, the program that installs the pinned Ansible, and the
hash-locked requirements. It also writes the pull program's configuration. This tool produces the
record that names those files at a commit of `main`, their hashes and the configuration text, and
checks a record against the repository.

The pin of each file is the last commit that changed it, read from the history, so the record
never names a commit that a squash merge could remove. That is enforced here, not assumed: both
commands refuse a shallow clone, whose history cannot say which commit last changed a file, then
fetch `main` from `origin` afresh and refuse without it. Both then refuse unless HEAD is the tip
of that fetched `main`: the history a pin is read from and the files the configuration is rendered
from are HEAD's, so a checkout behind `main` would call a record current that `main` has since
replaced. `verify` also refuses a record whose pin is not an ancestor of the tip, so a record
built on a branch, or one that names a commit that only a pull request's ref or a fork holds, is
never accepted. `origin` is taken to be `branchLeft/shared-infra`: the tool runs in a checkout of
it.

The configuration is not written a second time here. Its keys are read from the role's own task,
its values from the role's own variable files, the shared include
`playbooks/includes/pull_trigger_common.yml` and edge1's trust file `trust/edge1.yml` (the
signer allowlist), and it is serialised the way Ansible's `to_nice_json` does;
`test_pull_bootstrap` runs the role's own task and compares the bytes. The shared include
derives the playbook from `enrolled_host`: the tool fills only plain `{{ name }}` references,
from the variable files and from `enrolled_host` set to the stem of the one playbook, and
refuses any other template. It refuses a playbook that does not load exactly those two files and
set `enrolled_host` to that stem, so the files it reads are the files the host will run.

Usage:

    pull_bootstrap.py generate --repo DIR --out FILE
    pull_bootstrap.py verify --repo DIR --record FILE

## seed_host_inputs.py: the writer of a host's inputs file

Place or rotate `/etc/branchleft/host-inputs.json`, the one root-only file the `host_inputs`
loader reads on a pulled host. The loader never writes it; this is the owner-run writer. It runs
ON the host, as root, with the interpreter the host already has (standard library only), and
seeds edge1, edget (edge-t), ops1, app1, appt1 (app-t1), dbt1 (db-t1) and mx1. appt1 and dbt1 have
only typed inputs: the tenant entry controller's key, and for appt1 its source addresses (one line,
space-separated) and for dbt1 its address. edget has two inputs, `ci_jump_user` and
`ci_jump_spool_user` (the names of its two jump accounts), each typed because it exists nowhere on
the host; the second is added later with `--set ci_jump_spool_user` when the spool tunnels are wanted. mx1 has one input, `mx1_abuse_page_token`, typed for the same reason. db1 already has its file and no live file to read; a test names it, so
a new host row in the loader fails until it is classified.

What it does, in this order:

1. Refuses unless the effective user is root and `/`, `/etc` and `/etc/branchleft` are real
   directories owned by root that neither their group nor others can write (the loader's own
   rule, held to the loader's list by a test). The destination is a constant: there is no path
   flag, and no value is ever an argument. An argument it does not know is refused without being
   shown, because it might be a value typed by mistake.
2. For each key of the host's row, in order, takes the value from the first live file that holds
   it. The one table, in the tool, says which: `monitoring.env` for the monitoring keys;
   `ntfy-pager.env` and then `monitoring.env` for the four pager keys (the unit loads the pager's
   file later, so it wins, and the hand runbook put them in `monitoring.env` first);
   `backup-worker.env` for the worker keys; `db1-ca.pem` whole for the CA; the lines of
   `backup-worker-recipients` for the tenants, in order; `state-copy.env` for the state-copy keys;
   `website.env` for the app1 contact keys. `tenant_compose_stacks` is not a file, and no host's
   row holds it yet: the tool lists it in `NOT_YET_ROUTED`, so it reads it for a host only once
   that host's loader row names it (the tenant ring's app host, wired later; app1 never). For
   such a host the tool runs the volume program (`/root/platform-provision/provision_tenant_volume.py
--list-claims`, the one process it starts, by that fixed path with no shell, no input and a
   clean environment, and only when the program is a regular file owned by root and writable by
   no one else) and reads each claimed tenant's `/opt/branchleft/<slug>/compose.yml`,
   `/etc/branchleft/<slug>.env` and `/etc/branchleft/<slug>.image.env` with the checks below. A
   claim the role's module would refuse (a slug or uid of the wrong shape, a repeat, the mail
   spool) makes the whole list unusable before any path is built from it. A claimed tenant with
   none of the three files is left out and named; one with only some, or an empty one, is
   unusable and nothing is written. The report names the tenants and never a text.
   A value is the raw text after the first equals sign, which is what the roles write, so the
   first apply finds nothing to change. Live always wins and is never prompted over. A live file
   that is a link, not a regular file, not owned by root, writable by others or not valid text,
   and a key found twice in one file, are reported by file and key name and treated as not found;
   the tool never guesses between two values.
3. Asks a hidden prompt (`getpass`) for each key it could not find live: the tenants as
   `slug recipient` lines until an empty one, the CA as the path of a PEM file (a certificate,
   never one holding a private key), and app1's deploy slots as `stack public_key [adopt]` lines
   until an empty one (`adopt`, the literal word at the end, sets `adopt_existing`; a slot the
   host already runs needs it). A slot line that is malformed, or repeats a stack or a key, is
   refused and the whole list is left missing, so nothing is written and the line is never shown.
   The tool checks each slot's shape at the prompt: a stack, then the type `ssh-ed25519`, then a
   base64 key. It drops any comment, and it discards pending terminal input on a refusal. The role
   checks the key and the stack again on the host. An empty answer,
   or no terminal, leaves the key missing. edge1's `ci_jump_user`, the CI jump account's name, is
   typed in the same way: it exists on no live file, and it is held out of the repository and of
   every log, so the prompt is hidden and the name is never printed (a fill asks for it last; on
   a host whose file already exists, add it once with `--set ci_jump_user`, see below). The
   mail host's publish-only token is typed twice, once on each host and with the same value: as
   `ntfy_pager_mx1_token` on edge1 (it becomes a token of the ntfy server) and as
   `mx1_abuse_page_token` on mx1 (it is what the mail host presents). It is optional on both. The
   value's form, and how to make one, are in `ansible/roles/ntfy_pager/README.md`, "Making the value of NTFY_MX1_TOKEN". A
   tenant stack is never asked for: `tenant_compose_stacks` that cannot be read live stays
   missing.
4. If any key is missing, writes nothing, names the missing keys, and exits 1. A rerun then needs
   no `--replace`, and the loader never meets a half file.
5. Writes a temporary file in `/etc/branchleft` created exclusively with mode `0600`, owner
   root:root, syncs it, then puts it in place with a hard link (which fails if the destination
   exists, even as a link) or, with `--replace`, a rename; syncs the directory; and reads the
   destination back: a regular `root:root 0600` file whose JSON equals what was written. The
   temporary file is removed on any failure. An existing file is refused before anything is read
   unless `--replace` is given.

`--host H --set KEY` changes one key of an existing file: the file must be regular, `root:root
0600`, one JSON object with keys inside the row, and KEY must be in the row. The new value is
asked with `getpass`; nothing else changes; the file is replaced atomically as above. It prints
the key name and the byte length of the new value, to catch a truncated paste, and never the
value. On edge1 whose file was placed before the jump account existed, this is the one-time owner
step that adds the twelfth key, as root on the host:
`python3 -I seed_host_inputs.py --host edge1 --set ci_jump_user`. Do not run the fill step with `--replace` between a `--set` and the apply that delivers it:
the fill reads the live files, which still hold the old value.

The provisioning controller's two jump account names on ops1
(`provisioning_controller_host_edge1_jump_user`, `provisioning_controller_host_edget_jump_user`) and
the address of the demo tenant's Ghost owner (`provisioning_controller_host_demo_tenant_owner_email`)
are optional and set-only. The fill never asks for them; each is typed once, at a hidden
prompt, with `--host ops1 --set KEY` (run as root on ops1, after the apply that delivers this tool and
the loader row). Each name is never printed. Run them one at a time:

```text
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set provisioning_controller_host_edge1_jump_user
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set provisioning_controller_host_edget_jump_user
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set provisioning_controller_host_demo_tenant_owner_email
```

The people invited to try the platform (`control_plane_trial_invitees`, optional and set-only) are typed the same way,
as one line of addresses separated by commas. Setting it again replaces the whole list; the owner's
own sealed address is always included and need not be typed. The next gated apply writes the lists:

```text
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set control_plane_trial_invitees
```

The ledger writer key (`ring_controller_host_ledger_writer_key`) is typed the same way, once, as one hidden line:
the Proton Pass entry's access key id, one space, then its secret key. The role writes the two-line key file
(`/etc/branchleft/ring-controller/ledger-writer/ledger-writer.key`, `0400`, owned by `ring-controller`, in a `0700` directory of its own) from it. Until it is
set, the ledger is off and the ops1 run goes on.

```text
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set ring_controller_host_ledger_writer_key
```

`--set tenant_compose_stacks`, on a host whose row holds the key (none does yet, so today it is
refused as `bad-key`), is the one `--set` that asks nothing: it reads the stacks from the
live files exactly as the fill does, and changes that key only. Every other key of the existing
file is carried over as it stands. This is the command for a host whose file already holds other
keys, and above all one that holds a key with no live source (one that was only ever typed, such
as `deploy_slot_keys_slots`). `--replace` is not that command: the fill never reads the old file,
so it asks for such a key again and writes nothing if it is not answered, and a tool that does not
know the key writes a file without it. If no stack can be read, nothing is changed. Nor is
anything changed when a tenant would drop out: a slug the file already holds that the new read
does not return, or a claimed tenant with no stack on the host (the fill leaves such a tenant out
and says so; a write over an existing key refuses). The refusal names the slugs, never a text.
There is no path yet to remove a tenant on purpose; a tenant stays listed.

Output is key names in three lists (filled from live, typed, still missing), the unusable live
sources by file and key, and the path written. A failure prints the exception class, never its
text. No value passes through `print`, logging or an argument list; `test_seed_host_inputs`
plants sentinel values in the live files and in the typed answers and scans every output.

The key-to-file table lives only in the tool. `test_seed_host_inputs` holds it to its
authorities: the host rows equal the loader's `host_inputs_required_by_host` both ways, each
`NAME` equals the role's own (`monitoring_stack_env_keys`, the pager's `ntfy_pager_env_lines`
and `ntfy_pager_env_names`, and the `NAME={{ input }}` lines of `backup-worker.env.j2` and
`state-copy.env.j2`, and of `website.env.j2` for app1), and each path equals the role's constant.
For the stacks, the stack and configuration directories and the volume program's path equal
`tenant_compose`'s own variables (one home: the tool holds copies of the constants and a test
fails when they differ), the three file names equal the ones its tasks write, and the slug, uid
and claim rules equal its module's.

Usage, on the host as root:

    python3 -I seed_host_inputs.py --host edge1|edget|ops1|app1|appt1|dbt1|mx1|demo1 [--replace]
    python3 -I seed_host_inputs.py --host edge1|edget|ops1|app1|appt1|dbt1|mx1|demo1 --set KEY

On demo1 the key `export_bundler_controller_key` is set only: the fill never asks for it, and
`--set export_bundler_controller_key` types it once, hidden, as one `ssh-ed25519` public key line
with no option and no comment (the public half of the key ops1 holds for demo1's export route).

The one seed command per host that this change adds, run as root on that host:

    python3 -I seed_host_inputs.py --host appt1
    python3 -I seed_host_inputs.py --host dbt1

It is at `/var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py` once a commit that
holds it has been applied on the host. On `appt1` and `dbt1` the owner's bootstrap
(`playbooks/bootstrap/HOST.yml`, `checks/check_enrolment.md` R12) also installs it, root-only (`0700`),
at `/usr/local/sbin/seed_host_inputs.py`, because a plan runs in check mode and never replaces `current`:
the host is seeded from that path before it joins the gated list, and no hand copy is made.

Once the host is under the gated pull, the `seed_host_inputs_tool` role (the fourth role of both playbooks, right after
the loader) installs the same file at the same path with the same mode, so a delivery replaces a stale copy; it
reads no inputs file. The other hosts' copies stay a hand step.

A check run on `appt1` and `dbt1` shows the installed tool's digest in the look
(`seed-tool-appt1`, `seed-tool-dbt1` in `look/facts.json`, see "The look" in
`roles/pull_trigger/README.md`). It equals `sha256sum ansible/tools/seed_host_inputs.py` at the
checked commit when the host holds that commit's tool. The seed command's `written:` line is not
a look fact: the inputs file is outside every place a file fact may read, because it holds
secrets.

## The three guards of the demo1 root bootstrap

`pubkey_only.py`, `ci_key_line.py` and `spool_image_gate.py` are small, standard-library-only
programs that the demo1 bootstrap runbook calls before it changes anything on the host, so that a
mistake stops there and not on a production machine. Each prints a verdict and a reason code, never
a key, a line read back, an address or any other text it was given; an argument it does not know is
refused as `usage error` without being shown. Each is run as the runbook prints it, with the
interpreter of the pinned worktree's virtual environment in isolated mode:
`python -I ansible/tools/<tool>.py ...`. Each has its own test file, and each test file holds a
corpus of bad inputs that must be refused with their own reason code, runs the same corpus against
a stand-in that accepts everything to show each case would go red without the guard, runs the exact
command line, and plants sentinels to prove nothing leaks. CI runs them in the `Test the tools`
step. The tools, their tests and the captured output in `fixtures/` merge on the reviewer App's
approval and the `Test the tools` step.

### pubkey_only.py: a file that is one public key and nothing else

    pubkey_only.py check FILE [--type ssh-ed25519]

Exit 0 and `pubkey=ok type=T fingerprint=SHA256:...`, or exit 1 and `pubkey=REFUSED reason=CODE`.
The reasons are `unreadable`, `too_large` (over 2 KiB), `private_key` (armour, or the binary
magic, of a private key anywhere in the file), `not_text`, `empty`, `several_lines`,
`options_in_front` (anything before the key type), `several_keys` (a second key type or key body
after the first key; the rest of the line is a comment and nothing else), `bad_shape` (not a key type the `ci_login`
role accepts, a body of the wrong length, or a body that does not name its own type) and
`wrong_type` (with `--type`). The key shapes are the `ci_login` role's `ci_login_key_shapes`, held
equal by a test.

### ci_key_line.py: the two forced-command lines of a CI account

    ci_key_line.py build --mode check|apply --pub FILE --from IPV4
    ci_key_line.py verify --file READBACK --check-pub FILE --apply-pub FILE --from IPV4 [--not-keys FILE]

`build` runs the public-key check (an `ssh-ed25519` key is required) and prints exactly
`restrict,from="IPV4",command="sudo /usr/local/sbin/pull-trigger --mode MODE" ssh-ed25519 BODY`
on stdout, with the key's comment dropped. A refusal writes `keyline=REFUSED reason=CODE` to stderr
and nothing to stdout, so a redirect into a key file never receives it. The address is a dotted
quad in plain form (`bad_from` otherwise); a mode other than the two is `bad_mode`. `--from` is
required by both subcommands: leaving it out is a `usage error`, so a line with no source address
cannot be built or accepted.

`verify` rebuilds both lines and requires the read-back to equal them byte for byte: check then
apply, two lines, a final line break, nothing else. It prints `keylines=ok` or exit 1 and
`keylines=REFUSED reason=CODE`. The reasons are `check_pub_*` and `apply_pub_*` (the public-key
reasons above), `same_key_both_modes`, `key_in_not_keys` (a key body present in the `--not-keys`
file, which is how a stop-gap key shared with another host is refused as this host's own),
`not_keys_unreadable`, `readback_unreadable` (including over 4 KiB), `bad_from`, `line_count`,
`order_swapped`, `restrict_missing`, `command_mismatch`, `from_missing` (a read-back line with no
`from=`), `several_from` (more than one), `from_mismatch`, `options_differ`,
`key_mismatch` and `not_identical`. The program path, the option and the two modes are the
`ci_login` role's, held equal to it, to the `pull_trigger` role and to the role's sudoers grant by
tests.

### spool_image_gate.py: the mail spool's image is on the host

    spool_image_gate.py ref --compose FILE (--pin-file FILE | --no-pin)
    spool_image_gate.py check --ref REF   (the output of `docker image inspect REF` on stdin)

`ref` prints the digest-pinned image the host would run. Where the host has its pin file
`/etc/branchleft/mail-spool.image.env`, the runbook reads it over ssh into a file and passes
`--pin-file`: the file must be exactly one `IMAGE=<name>[:<tag>]@sha256:<64 hex digits>` line (the role's
own pattern), and the printed image is that one, not the Compose file's. Anything else is refused
on stderr as `ref=REFUSED reason=CODE`: `pin_old_form` (the older `MAIL_SPOOL_IMAGE=` form),
`pin_malformed` (any other text, a second line, carriage returns, quotes, over 4 KiB) or
`pin_unreadable`. Only where the pin file was checked to be absent on the host does the runbook
pass `--no-pin`, and then the image is the `mail-spool` service's in the vendored Compose file
(`compose_unreadable`, `compose_too_large`, `no_image`, `several_images`, `ref_not_digest_pinned`).
Naming neither flag, or both, is a `usage error`, so the pin file cannot be skipped by leaving it
out.

`check` prints `gate=pass`, or exit 1 and `gate=STOP reason=CODE`: `ref_not_digest_pinned`,
`no_output`, `unreadable`, `image_absent` (the empty list `docker` prints with exit 1),
`several_images`, `no_repo_digest` (the image lists no `RepoDigests`, empty, null or missing: the
daemon finding it by name does not show it is the pinned one), `digest_mismatch`. It passes only
when exactly one image came back and its `RepoDigests` hold the pinned digest (under any name).
The pattern and the service are the `demo1_egress_spool` role's, held equal by a test. The two
fixtures are real `docker image inspect` output (Docker 29, containerd image store) for a loaded
image queried by its digest-form reference, and for an absent one.

## carry_broker_release.py: a verified broker release, carried into the role

`broker_deploy` fetches nothing: it takes a release's files from its own `files/releases/VERSION/`
and holds each to a sha256 in `broker_deploy_release_pins`, so a reviewed commit chooses the
release. This tool makes that one commit's content from a release tarball the owner has verified.
It runs on a workstation with the system `/usr/bin/python3` and the standard library only (no
PyYAML, no virtualenv, no pip), never on a host, and reads no network.

CI now does steps 1 to 3 for the newest `broker-v` tag, but only when someone starts
`.github/workflows/broker-carry.yml` by hand on main. It runs the attestation through
`check_broker_attestation.py`, the dry run and the write. `push_carry_branch.py` then pushes the carried
files to branch `broker-carry-VERSION` as one signed commit. The workflow opens no pull request: its
summary holds the pull request text, and whoever starts the run opens the pull request. It refuses
(and pushes nothing) unless the attestation names the release workflow and the tag, which
ghost-platform's release job cuts. The steps below remain the manual route, for a release CI cannot
carry.

Order of the owner's steps (the broker runbook's section "Release artifact and how to verify it"
holds the download and the attestation commands):

1. Download the tarball and its bundle, and run `gh attestation verify` as the runbook prints it,
   with the tag's signer workflow and source ref. Then take the digest from the tarball file
   itself, not from the release page's `.sha256` file:

       DIGEST=$(shasum -a 256 broker-bundle-0.1.0.tar.gz | cut -d' ' -f1)
       echo "$DIGEST"

   The tool reads that same file and refuses unless its bytes hash to `$DIGEST`. Check that
   `$DIGEST` equals the subject digest the verify output names for the tarball; if they differ,
   stop, because the file is not the attested one.

2. Run the tool without `--write`. It prints the pins and `carry=CHECKED`, and changes nothing:

       /usr/bin/python3 -I ansible/tools/carry_broker_release.py --version 0.1.0 --tarball broker-bundle-0.1.0.tar.gz --tarball-sha256 "$DIGEST"

3. Run it with `--write`, from a worktree of `main`, then commit the files and the defaults change
   in one pull request.

Usage:

    carry_broker_release.py --version X.Y.Z --tarball FILE --tarball-sha256 HEX [--write]

`--tarball-sha256` is the sha256 of `--tarball` itself (64 lower-case hex digits, from
`shasum -a 256 FILE`), so both flags name the same file. `--help` prints the same.

What it refuses, each with `carry=REFUSED reason=CODE` and exit 1, before anything is written:
`version_not_major_minor_patch`, `digest_not_64_lower_hex`, `tarball_not_a_plain_file`,
`tarball_unreadable`, `tarball_too_large`, `tarball_digest_differs` (the bytes are not the attested
digest), `not_a_gzip_tarball`, `too_many_members`, `path_not_plain` (a member name outside the
role's path rule: absolute, dot-dot, a leading dot, a space), `repeated_path`,
`member_not_a_plain_file` (a link, device or pipe), `release_too_large`, `file_is_also_a_directory`,
`no_entry_point` (no `broker.mjs`), `defaults_not_placeholders`, `defaults_do_not_read_back`,
`release_already_carried`. `path_escapes_release` and `write_did_not_read_back` stop the write
itself and remove what it made. An unknown argument exits 2 with `reason=usage_error` and is never
shown. Nothing read from the tarball is printed except the member paths that passed the path rule
and their digests.

The tool never extracts with `tarfile`: it reads each regular file's bytes, writes it with an
exclusive create that does not follow a link, mode 0644, and reads it back. The role's defaults
are edited only where they are the two placeholder lines (`broker_deploy_release_version: ''` and
`broker_deploy_release_pins: {}`, each exactly once), or where they are a block this tool already
wrote. A later release is carried beside the ones pinned there: its version line is set to the new
release, its pins go in as the first release of the mapping, and every other line of the defaults
and of the earlier releases is kept as it was (a test holds their release files byte-identical). A
release already pinned is refused with `release_already_carried`. The block is read back by a
strict line reader that accepts only the shape it writes (no YAML library is used), and it must
equal the version and pins. Every path
and digest is quoted, so a path such as `true` or a digest of digits stays text. If the defaults
cannot be replaced, the release directory is removed again.

The tool does not verify an attestation, and a pin proves the bytes did not change since they were
chosen, not that CI built them: the owner's verify step above is what ties the digest to the
release workflow. `test_carry_broker_release` runs the role's own `_release_pin.yml` with
ansible-playbook against what the tool wrote, and holds the path rule, the entry point and the
two placeholder lines to the role.

## The host look (`host_look.py`, `host_look_client.py`, `.github/workflows/host-look.yml`)

The read-only look at one host, on request, for an agent that never opens a connection and holds no
key. The agent dispatches the workflow `host-look.yml` on `main` with two choices, a host and a
check. The job sends one word, the check name, over the look key; the host's forced command is
`sudo /usr/local/sbin/host-look`, which looks the name up in its own closed table and runs only that
check's fixed steps, then prints named fields from them. The answer is in the job log, which is
world-readable because this repository is public, so it holds fixed fields and nothing else (below).

**One home.** `host_look.py` holds the list of hosts (`app1`, `appt1`, `db1`, `dbt1`, `demo1`,
`edge1`, `edget`, `micros1`, `ops1`; never `mx1`), the table of checks and the schema of the fields
each may print. The jump chain is cut by host name: `edge1` connects with no jump, `edget` connects
through `edge1` alone, and every other host through the full chain. The target's address must be the one
its own jump secret names (`SSH_JUMP_HOST` for `edge1`, `SSH_JUMP2_HOST` for `edget`); a mismatch is
refused, never routed through `edge1` quietly. It is the
program on the host and the list the workflow's two menus must equal (a test holds them equal).

**Host keys.** The client checks each host key strictly, against the repository secret `ANSIBLE_KNOWN_HOSTS`
and, beside it, `look_known_hosts` in this directory: one `NAME ssh-ed25519 KEY` line per host, public
keys only, by the look's host name and never an address (the repository is public). The client joins
each name to the address it already holds in its own secrets (the target's by its name, `edge1` as the
first jump, `edget` as the second hop) when it writes the temporary known-hosts file, so a line for one
host never vouches for another's address. A line comes from the delivery, not from the look: the
`host_look` role, run on the host by the gated pull, compares the line with the host's own
`/etc/ssh/ssh_host_ed25519_key.pub` and stops that host's run when they differ, and for a host with
no line its key is in the plan log as the look fact `NAME-ssh-host-key`. See the role's README, "Host keys". A malformed file
refuses every look (`the-committed-host-keys-are-malformed`); `test_host_look.py` holds the file in the
repository to the format and to the look's host list.

**What a step is.** One of seven typed kinds (the last two are described under "Named reads"): a command as an argument list (`systemctl is-active` and
`show` of named properties of named units, `docker ps` and `docker image ls`, `journalctl -u UNIT -n
N` or `-t IDENT -n N` bounded to 500 lines, `ss -ltn`), a per-container `docker inspect` with one
fixed format that reads image id, state, health, restarts and start time and never the environment,
a name or an image name, the last lines of two pull-trigger files, the SHA-256 of named delivered
files, and the kinds, modes and owners of the entries of `/etc/branchleft` and two of its
subdirectories (never a name, a file's content, or `break-glass`). Two more read one named file each: an
image pin file, for the one digest in its line, and root's docker client configuration, for its size
alone (it is never opened). No shell is used. Before any check runs, every step of it is held to the read-only
rules; a step that could write, or names a unit, file or format outside the lists, stops the check
and nothing runs.

**What it prints.** Each check has a formatter that reads the raw output on the host and prints only
`name: value` lines. The name must be in the check's schema (`SCHEMAS`) and the value of its type: a
count, a boolean (`secrets_dir_root_only: true`), a status word from a closed set, a UTC timestamp,
or a digest. Never a name, an id, an address, a port, a path or a line of free text. An error is an
exit code (`containers_exit: 1`) or a word from a closed set, never its message. A tenant is a
position, never its id (`controller_run_2_status: stopped`, `controller_run_2_stop_reason:
step-failed`, `controller_run_2_stopped_step: render-host-secrets`: a step name only from the
controller's closed list of plan steps, else `other`), the journal checks print counts of lines by class (`error`, `timeout`, `denied`, and
for ssh the accepted and failed logins) and the first and last time, and the file checks print
`secrets_dir_files: 7`. A value that does not fit is not printed and is counted in `fields_rejected`.
`host_look_client.py` keeps a line only if it is a field of the check's schema with a value of its
type (so an ssh error with an address is dropped and counted in `lines_dropped`). The sabotage tests
plant a tenant id, addresses, a secret path and a login in the input of every check and hold that
none reaches the output. What the job log no longer shows (journal text, container and image names,
listening addresses and ports, the names of files under `/etc/branchleft`) needs a private channel,
which is the owner's decision.

**Counts of the entry points' results.** `controller-pass` also prints counts, never a name: for the app
host's entry point, `entry_verb_<verb>_<done|failed|refused>` for each of its eight verbs; for the
database host's, `db_entry_created`, `db_entry_created_undelivered` and `db_entry_refused`; for the
approvals relay, `relay_runs_added`, `relay_approvals_added`, `relay_runs_unchanged` and
`relay_runs_refused`, plus `relay_runs_removed` (runs that removed at least one approval the source no
longer lists) and `relay_approvals_removed` (the approvals removed). `relay_ledger_held_last` is how many
approvals the ledger held after the last relay run that printed a count (`none` if none did). A line of another
verb or result is counted nowhere.

**The controller's run history.** `controller-pass` also reads one file on ops1, the controller's
`/var/lib/branchleft/provisioning-controller/run-state.jsonl` (the named read `run-state`), for what
the journal at `-n 200` no longer reaches: whether an approval's run ended in `run-complete`, and its
step counts. It prints `run_state_status` (`ok`, or one word for why the file was not read),
`run_state_lines` (lines of the controller's own shape), `run_state_lines_refused` (any other line, but
for a last line with no newline, which is a write that never finished and is ignored as the executor
ignores it), `run_state_approvals`, `run_state_approvals_run_complete`, and `run_state_first_record`
and `run_state_last_record` (UTC, to the second). Then, by position (the order each approval first
appears, the last 20 shown) and never by id, `run_state_N_*`: `final` (the approval's last event, one
of the eight the controller writes), `tenant` (`demo-tenant` when its step keys name the register
entry that keeps the demo slot, else `other`, `unknown`, `mixed` or `none`), `steps_complete` and
`steps_not_applicable` (steps whose last done record is that event, each counted once), `steps_failed`,
`attempts_failed`, `digest_mismatches`, `run_complete_records`, `last_failure` (the word of
`STEP_FAILURE_WORDS` for the last failed step, else `other`, or `none`) and `last_record`. Steps a
later pass found already done ("skipped" in the journal) are not recorded in the file, so they are not
printed; a complete run's `steps_complete` plus `steps_not_applicable` is its whole plan. A line is
accepted only when its approval id, time, event and step key (`TENANT/STEP`, the step one of the
controller's) have the controller's shapes; no id, key, digest, reason or tenant id is printed.

Then `run_state_step_STEP`, one for each of the controller's steps, for the demo tenant across every approval (records in file order): `complete` or `not-applicable` when such a completion is on record (a later started, failed or refused record does not replace it; if both are on record, the later one), else the step's last event (`started`, `failed`, `digest-mismatch`), `absent` when the register's demo entry is there, every line of the run history was read, and no record names the step; `unreadable` when the register was not read or holds no demo entry, and for a step with no completion on record when any line of the run history was refused (the refused line may have been its record). complete means a completion is on record; it does not say that the step's inputs are unchanged.

**Digests of delivered files.** `files-sha256` and `delivery` print `sha256_<name>` for each file in
`DIGEST_FIELDS`: a 64-digit digest, or `absent`, `not-regular`, `too-large` or `unreadable`. `files-sha256`
also prints `export_bundler_source_commit`: the commit id the export bundler was built from, read from
`/root/export-bundler/COMMIT` (the role writes it as `export_bundler_source_sha`). It is the id itself, 40
lower-case hex, or `absent` (no file) or `malformed`. `malformed` covers every other case: text that is not a
commit id, a symlink, a file that is not regular, a file over 256 bytes, and an unreadable file. The text of
a malformed file is never printed. Compare it with the pinned `export_bundler_source_sha` in the role's `defaults/main.yml` and with the
ghost-platform main commit it names; the digests show the bytes beside it. To show a
delivery, compute `git show <commit>:<path in the repository> | shasum -a 256` for the commit that was
applied (or hand-delivered) and compare. Three are for ghost-platform and website files that no
gated apply renders: `sha256_db_bounded_snapshot` and `sha256_db_rewrite_media_links` (db1,
`/opt/branchleft/db/provision/`, the file `db/provision/` holds on `main`) and `sha256_website_compose`
(app1, `deploy/compose.yml` of the website repository). A file that a role renders from a template (db1's
`compose.yml`) is not listed: its digest equals no file on `main`. edge1's monitoring stack lists
three byte copies the `monitoring_stack` role delivers: `sha256_edge1_alertmanager_template`,
`sha256_edge1_prometheus_alerts` and `sha256_edge1_prometheus_config` (compare with the file of the
same name under `hetzner/monitoring/stack/`; the config is whichever of the role's two renderings it
chose). Only the stack's `alertmanager` and `prometheus` directories are listed, never its root or
`ntfy` and `grafana`. A listed file must sit directly in
one of `DIGEST_DIRECTORIES` and must not be named like a secret (`SECRET_FILE_NAME`), checked by
`assert_digest_path` on every digest step; a path outside both stops the check before any file is
opened. Adding a file is a row in `DIGEST_FIELDS`, and a directory is a row in `DIGEST_DIRECTORIES`.

**Named reads.** Two step kinds read a fixed thing and print only counts, booleans and closed words.
`EachImage` runs `docker image inspect` of each image the listing names, with the one format that reads
the `org.opencontainers.image.revision` label (a 40-digit commit or `none`; never the environment or
another label). `Fact(name)` reads the files `FACT_FILES` lists for that name, one exact path each
(never a directory or a pattern), and `assert_fact_path` refuses a path that is not clean and absolute
or has any component named like a secret (`SECRET_FILE_NAME`). The guard is not widened: a file is
added by naming its exact path in `FACT_FILES`, and `test_host_look.py` pins the whole table. The text
of a file read this way is parsed in memory and never printed, and a link is not read (the resolver
file is the one exception: it is a link to the resolver's stub on most hosts, and is read only).
The one exemption from the secret rule is the read `jump-keys`, whose one file is the jump hosts' key
file, `/etc/ssh/authorized_keys.d/branchleft-jump` (`JUMP_KEY_FILE`, the ci_jump role's
`ci_jump_key_file`): its directory is named `authorized_keys.d`, which `SECRET_FILE_NAME` matches. The
exemption (`FACT_PATH_EXEMPTIONS`) is by the read's name and that whole path together; the same path
under another name, and any other path under this name, are still refused, and the path must still be
clean. `NamedReadGuardTests` pins both, and holds a red-then-green test that a widened exemption would
read another file in that directory.

Which check shows which field, with no new check name (the workflow's menu is unchanged):

| Check                      | Fields added                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `controller-pass` (ops1)   | `tenant_ids_*`: whether the controller's register and the API's demo register carry the same tenant ids (`tenant_ids_match`, `_both`, `_controller_only`, `_demo_only`, the entry counts and `tenant_ids_controller_demo_slot_entries`), never an id. `essentials_requests_*` and `essentials_pending_demo_tenant` / `_other_tenant`: the API's pending Essentials requests, by whether the tenant is in the demo register.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `delivery`, `files-sha256` | `sha256_db_extract_tenant_binlog` (db1), `sha256_demo_slot_wrapper`, `sha256_demo_go_live`, `sha256_demo_render_site` (demo1; the last two are read through the `current` link of the release directory).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `delivery` (demo1)         | `demo_edge_*`: the staged candidate of the demo edge's site file, as the count of its site blocks, of its federation refusal matchers (one per slot) and of those that name exactly the ActivityPub, WebFinger and NodeInfo paths, of the handlers that answer 404 for them, and of any other line that names one of the paths (`demo_edge_federation_other_lines`, which is 0 when nothing could serve one).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `units`, `unit-status`     | The demo egress unit and its dead-man revert timer, and the host-egress service and timer, join `UNITS` like the others (active, since, restarts). The revert timer is a transient unit: `inactive` is no apply waiting to be confirmed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `unit-status`              | `broker_sandbox_*`: the broker unit's loaded sandbox, as `systemctl show` of four properties: `protect_system`, the counts of writable and read-only paths, whether `/var/lib/docker/volumes` and `/run/branchleft` are writable, and whether systemd needs a reload. It is the loaded unit, not the running process's namespace: compare it with the broker's `since` time.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `unit-status`              | `tenant_routers_*`: the tenant health routers (`branchleft-tenant-health@<uid>`). `wired` is `no` on a host the routers are not installed on, and that is not red. Otherwise `claims` counts the claimed tenants, `active` those whose router unit is active, `absent` those with no router unit, `healthy` those whose `/healthz` answers 200 on the bind address, and `red` those that are not both active and healthy. No tenant name, uid, port or address is printed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `containers`               | `docker_server_major`: the Docker server's major version number.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `image-digests`            | `image_N_revision`: the revision label of the Nth listed image, or `none`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `etc-branchleft`           | `run_branchleft_*`: the slot wrapper's lock directory as a listing, with `run_branchleft_files_not_private` (lock files that are not root-owned and closed to group and others). `counter_volume_*`, `counter_file_*` and `run_branchleft_dir_*`: kind, mode, owner uid and group gid of the website's counter volume directory and its counter file (app1) and of the lock directory, by `lstat`; the file is never opened. `journey_dir_*`: on ops1, the journey directory as a listing (`journey_dir_files` is 2 once both the test user's password file and the mail sink read token exist; `journey_dir_files_not_private` is 0 while each is root-owned and closed to group and others). It prints no name, and no mtime: the token's name is refused as a named read by the secret-name rule, which is not widened. `signin_settings_*` (ops1; `absent` on every other host): `signin_settings_status` (`ok`, or the state word of the file, or `malformed`), `signin_settings_prospect_org` and `signin_settings_prospect_client` (whether the sign-up application's org id and client id are named), and `signin_settings_tenants` (how many tenant ids the file names). No id, name or other text of the file is printed. `signin_run_*` (ops1; the identity step's outcome record, `/var/lib/branchleft/control-plane/identity-outcome.json`): `signin_run_status` (the read-status words, or `malformed`), `signin_run_outcome` (one of `running`, `clean`, `hostname`, `token`, `drift`, `failed`, `tenants`, `restart`, `other`, or `unknown`), `signin_run_exit` (0 to 255, or `none`), and `signin_run_kind_<kind>` for each of `organisation`, `project`, `role`, `application`, `grant`, `smtp`, `user`, `text`, `policy` and `restriction`, plus `signin_run_kind_other` when the file names any other kind; all `true` or `false`. No name, detail or other text of the file is printed. No age field: a fact read carries no modification time. `signin_check_*` (ops1; `absent` elsewhere, and while the identity reconciler is on): what the read-only identity check found at the last delivery. `signin_check_status` as above, `signin_check_exit` (0 as wanted, 3 something would be created or differs, 4 the sign-in service could not be read, 2 the configuration is unusable), and one line for each kind of object (`organisation`, `project`, `role`, `application`, `grant`, `smtp`, `user`, `text`, `policy`, `restriction`, and `other` for any kind not listed): `none`, `create`, `differs` or `both`. No name of an object is kept or printed. `tenant_scrape_public_status` and `tenant_scrape_public_key`: edge1's monitoring tunnel public half, the role's plain copy `tunnel-public-key` in its key directory: `ok` with the type and base64 of one `ssh-ed25519` line (a comment is never printed), else `absent`, `unreadable` (more than one line, another type, or any other text), `not-regular` or `too-large`. `tenant_scrape_up_db_t1`, `tenant_scrape_up_app_t1` and `tenant_scrape_up_edge_t`: whether edge1's Prometheus reads each tenant host's `up` series, one word each: `up` (value 1), `down` (value 0), `absent` (Prometheus has no such series), `refused` (nothing listens: every host but edge1), `timeout`, or `error` (any other failure or answer shape). |
| `listeners`                | `default_route_v4_*` and `default_route_v6_count`: how many default routes the kernel holds and the kind of each IPv4 gateway (`onlink`, `private`, `public`, `loopback`, `link-local`, `other`) and its metric; `resolver_nameservers_*`: the resolver file's nameservers counted by kind of address. No address is printed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

`demo_edge_image` (in `image-digests`) is `present`, `absent` or `unknown`: whether the demo edge image the role pins is on the host, by the role's own check. It is `unknown` on any Docker failure or time-out, and while the role has no pin.

**`database-login`** is a check of its own (it is in the workflow's menu). It reads two files, each one exact path, and prints a state word for each, then the value only in its own shape. `database_login_verifier_status` and `database_login_verifier`: the check value of a database login, `$A$005$`, a 20-character salt and a 43-character digest, printed only when the whole file is that one value with at most one line end. `database_ca_certificate_status` and `database_ca_certificate`: the base64 body of a CA certificate on one line, printed only when the whole file is exactly one `CERTIFICATE` block with one line end after it, the body decodes strictly, and its DER has the one accepted shape: a v3 certificate with the subject and issuer equal, a commonName of the MySQL CA form, validity, a key, and exactly one extension (basicConstraints, CA true), with every length definite, minimal and inside its parent. The DER is read with the standard library only. Any other text, a second block, a private key, or a certificate of another shape is `malformed` and is not printed. A valid certificate could still carry hidden bytes inside its fields (for example in a value the shape does not check, such as the signature); this check cannot detect those. A file that is missing is `absent`; a link or other non-regular file is `not-regular`; a file over its size limit is `too-large`. The certificate file is written by the database's container, so it is read as hostile: never through a link, at most 8192 bytes. The verifier's password file beside it is never named.

**`ssh-effective`** is a check of its own (it is in the workflow's menu). It runs `sshd -T` and
`sshd -V`, each as the one exact argument list and nothing else (no `-f`, no `-C`, no path, user or
address), and prints `openssh_major` and `openssh_minor` (the version), `kexalgorithms` (the key
exchange the daemon resolves across every drop-in, as names from the closed list `KEX_NAMES`, any other
name printed as `other`), `kexalgorithms_lines`, `kex_count`, `kex_other`, `kex_post_quantum_first` (a
hybrid is first) and `kex_curve25519_offered` (a client without a hybrid can still connect). Nothing
else that `sshd -T` prints (a key path, a user, an address, a banner) is printed. The exit code of
either command is printed only when it is not 0.

In `unit-status`, `mail_collector_*`: the collector's decision and reason, read as a fact from the
state file the mail_collector role writes (`/etc/branchleft/mail-collector/state`).
`mail_collector_state_status` is `ok`, or `absent` when there is no file, `malformed` when the file
is not exactly a decision and a reason, or the file's own state word. `mail_collector_decision` is
`on`, `off` or `left-running`, and `mail_collector_reason` is `ready`, `not-configured`,
`no-host-listed` or `value-not-usable`. Only those words are printed, never the file's text.

**`portal-settings`** is a check of its own (it is in the workflow's menu, which is why its PR is an owner merge). It reads the portal database on ops1 in two fixed statements, by the same `docker exec` shape as the migrations read in `controller-pass`: `portal_settings_migration_recorded` (the 0021 migration's hash is in drizzle's record), `portal_settings_columns_present` (of the register's nine settings and placement columns), `portal_history_table`, `portal_history_status` (`read`, `absent` or `unreadable`), `portal_history_rows` (the count only, printed when the table is there), `portal_tenant_role` and `portal_tenant_history_update` / `_delete` (whether the tenant role holds UPDATE or DELETE on the history, column grants included, which the answer expects to be `false`). No tenant, value or role password is read into the output.

**`identity-counts`** is a check of its own (it is in the workflow's menu, which is why its PR is an owner merge). It counts what the sign-in service (Zitadel) holds, so a delivery can be compared before and after. It reads the `zitadel` database in the same container as the portal database, `eventstore.events2` (the event log, which keeps an entry after a deletion), in two fixed statements as the database administrator in a read-only session. It prints `identity_orgs_made`, `identity_orgs_removed` and `identity_orgs_last_made` (organisations `org.added` and `org.removed`); `identity_people_made`, `identity_people_and_machines_removed` (`user.removed` covers machine users) and `identity_people_last_made` (`user.human.added` and `user.human.selfregistered`); `identity_machines_made` (`user.machine.added`); the same organisations and people made through a sign-up form (creator `LOGIN`, or `user.human.selfregistered`) as `identity_orgs_made_by_form`, `identity_people_made_by_form` and `identity_form_last_made`; and one `identity_day_NN` line for each of the last 60 days that has any made entry (`YYYY-MM-DD orgs=N people=N form=N`). Names, logins, ids, domains and payloads are never selected. A failed read, a missing table or column, an answer of the wrong shape or a log with no organisation prints `identity_counts_status: unreadable` and nothing else.

**`portal-db-look`** is a check of its own (it is in the workflow's menu, which is why its PR is an owner merge). It reads the portal database on ops1 as the read-only `look` login (`control_plane_db_look_login`, which holds SELECT on the migration table and nothing else). Its one fixed statement is `docker exec --user postgres --env PGPASSFILE=/run/look/pgpass control-plane-db-1 psql --username=look ...`: the password is read by psql from the file the stack mounts, so it is in no argument, environment value or output. It prints `portal_db_look_status` (`read` or `unreadable`), `portal_db_look_migrations` (the count), `portal_db_look_last_migration` (the UTC time of the last migration, or `none`) and `portal_db_look_approval_table`. A row value, or any answer that is not that one line, prints `unreadable` and nothing else.

Four more portal reads run as `portal-settings` runs (the database container, a read-only session, the password by name, and a 5-second statement timeout; each one fixed statement that `assert_read_only` holds to its exact argument list). Each prints counts, booleans or fixed identifiers only, and an answer that is not its one line prints `<check>_status: unreadable` and nothing else:

- **`portal-billing`** (`portal.tenant_billing`, `portal.tenant_erasure_request`, `portal.approval`, `portal.tenant_register`, `portal.account`): `portal_billing_migration_recorded` (migration `0014_tenant_billing` is in drizzle's record, by its sha256), `portal_billing_rows`, `portal_cleanup_would_act`: one word for three things the owner acts on, `none` when all three are zero: a sign-up old enough to be deleted (30 days or more, no row in `portal.approval`, not paid), a customer marked overdue, and a request to erase. `some` means at least one of the three is not zero; the owner reads in the admin portal which, `unreadable` when the read failed or a count is missing. The three counts behind it are kept apart inside the query and are never printed: with one or two publishers a count of 1 would name which one it is, and "some" says the same without that. The owner reads in the admin portal which of the three it is.
- **`portal-documents`** (`portal.document_version`, `portal.document_acceptance`): `portal_document_versions_published` (rows whose `published_at` has passed) and `portal_documents_tenants_accepted` (distinct tenants with an acceptance).
- **`portal-controller-grants`** (`portal_controller` on `approval`, `controller_fact` and `move_approval`): `portal_controller_grant_<n>` lists each held `table.PRIVILEGE` pair, from fixed identifiers only; `portal_controller_move_approval_columns` and `..._unexpected_columns` count the readable columns of `move_approval`; `portal_controller_grants_within_expected` is `true` only when the held pairs are exactly `approval.SELECT`, `controller_fact.INSERT`, `controller_fact.SELECT` and `move_approval.SELECT`, on the ten named columns and no other. The expected set is what ghost-platform commit `f6f9ea9e` grants (migrations `0031_controller_fact` and `0032_controller_fact`, and the manifest's `controllerRole` grants); the test holds its digest, `9919ea27`, against the ops1 portal image pin.
- **`portal-placement`** (`portal.tenant_register`, `portal.tenant_history`): counts of allocated tenants (a host or a slot), of those with a host, a slot and an image digest (`portal_placement_allocated_complete` is their equality), of distinct hosts, of placement history rows, and of allocated tenants per ring. Host labels are not printed: the ring is the fixed enumerated label on main, and a host label is not.
- **`portal-accounts`**: counts of Professional enquiries, accounts, tenants with no account, tenants whose `zitadel_org_id` is not their account's `identity_org_id` (erased tenants aside), support-access readings by state and open support requests.
- **`ghost-services`**: compose stacks with a running `ghost-a` or `ghost-b`, those with both and those with one. A stack with neither running is not counted, and no project name is printed.
- **`warmup-ledger`**: day rows, last day, stage, last action, the real sends of the day before it and the `event` rows of the ledger's last seven days. The ledger has no deferred count. No reason, alert, gate or receiver is printed.
- **`prometheus-series`** (`edge1`): constant GETs of Prometheus on its loopback port: whether the last config reload worked, the number of scrape jobs, mx1's deferral, bounce and rejection counts over 6 hours, the SNDS reputation series and how many are red, the slot image series, the number of loaded alert rules and one SHA-256 of their sorted names (compare with `grep -h 'alert:' alerts.yml rules.d/* | awk '{print $NF}' | LC_ALL=C sort | shasum -a 256`). A missing series prints `absent`, never zero.
- **`edge-nat-counter`** (`edge1`): the number of masquerade rules of the table `ip branchleft_edge_nat` and the sum of their packet and byte counters. No rule text.
- **`grafana-health`** (`edge1`): the word Grafana's `/api/health` gives for its database. No credential is sent.
- **`edge-entry-key`** (`edget`): the option word of the controller's one key line: `restrict` only for `restrict,command="…"`, else `other` or `none`. Never the key or the command.
- **`journal-egress-revert`** (`demo1`): the journal of the dead-man revert's unit, as the other `journal-*` checks print one.

`portal-refusals` (sign-in refusals by class) is not built: no table or journal field on main records a refusal's class; the sign-in path answers `SIGN_IN_REFUSED` over HTTP and logs nothing.

Two more reads, neither runs a command. **`edget-caddy-upstreams`** (host `edget`) reads the Caddyfile on the host (`/opt/branchleft/edge/caddy/Caddyfile`, the file the `caddy-config` check proves the running Caddy reads). It prints counts only: `edget_caddy_sites`, `edget_caddy_upstreams`, `edget_caddy_upstreams_reachable`, `edget_caddy_upstreams_unreachable` and `edget_caddy_upstreams_unparsed` (a token that is not `host:port` with an ASCII port of 1 to 65535). Then, per upstream in file order, `edget_caddy_upstream_<n>_reachable` (`yes` or `no`) and `edget_caddy_upstream_<n>_tcp` (the connect's word). No label, address, host, port or hash of any of them is printed; upstreams past 200 are counted (`edget_caddy_upstreams_unlisted`), not listed. A connect is made only to an IPv4 address in the private networks the tenant router already probes; a name is never resolved and a public address is never connected. At most 40 connects run, each with a 2-second budget. **`uptime-independent-count`** (host `ops1`) reads the independent uptime collector's sample files (`/var/lib/branchleft/status-uptime/samples`) and prints the samples recorded in the last 24 hours, the endpoint file count and the newest sample's time (UTC). No endpoint name is printed. `secret-file-mode` also lists demo1's four fixed secret files (the broker environment, the mail spool environment, the node exporter's TLS key and the demo DNS-01 token).

**`journal-ssh-keys`** is a check of its own (it is in the workflow's menu). It is one
`journalctl -u ssh.service -n 5000 --no-pager -o short-iso --grep='Accepted \w+ for '`: the last 5000
accepted logins, not the last 5000 lines, so the failed attempts a public host collects do not crowd
a key that logs in rarely out of the window (the first and last entry times say how far back it
reaches). That is the one journal read wider than 500 lines, and it is allowed by exact match:
`_assert_journalctl` lets `JOURNAL_ACCEPTED_GREP` (no other `--grep`, and not twice) only for `-u
ssh.service`, only up to `JOURNAL_WIDE_MAX_LINES`; every other journal read stays at 500
(`JournalWindowGuardTests`, with a red-then-green test for the unit and the bound). It prints, for each distinct
accepted key, source and account, one row `ssh_key_N_*`: `fingerprint` (the SHA256 fingerprint of
the key's public half, 43 characters and no more; for a certificate login, the certificate's own),
`label` (`controller` or `ci` when the fingerprint is in the closed table `KEY_LABELS`, else
`other`), `source` (`edget` when the address is the second hop's, the one entry in `KEY_SOURCES`,
else the kind of the address: `private`, `loopback`, `public`, `link-local`, `other`), `user` (the
account when it is in the closed list `KEY_ACCOUNTS`, else `other`) and `count`. At most 60 rows;
`journal_ssh_keys_groups` is how many there were. `journal_ssh_keys_accepted`,
`_accepted_with_key` and `_accepted_without_key` count the accepted logins (a password login has
no key and no row), and the entry counts and first and last times are those of every journal check.
A line counts only when `Accepted` starts sshd's message (a refused user named `Accepted` does not
make a login), and an IPv4-mapped IPv6 source is read as its IPv4 address. No address, no port and no account name outside the list is printed; a test holds each table equal
to the repository's own copy (the second hop's owner variables and the roles' account names). The
jump account's name is held out of this public repository, so a login as it prints `other`.
Each host shows its own sshd: app-t1 and db-t1 show the controller's key arriving from `edget`, and
edge1 and edge-t show it accepted by the jump account (printed as `other`, as its name is held out).

**`journal-deploy`** (ops1) reads the deploy wrapper's refusals. `branchleft_deploy.py` writes each
refused or failed deploy to the journal under the tag `branchleft-deploy` as `'<stack>': refused:
<error>`. The check is `journalctl -t branchleft-deploy -n 20 --since=-14d`: the newest 20 entries in
the last 14 days. It prints the usual journal counts, then `journal_deploy_refusals` and, for each
refusal in those entries, `journal_deploy_refusal_<n>_at` (UTC), `_stack` and `_class`, one closed word
for the message. `_stack` is printed only when it is one of the platform stacks in `PLATFORM_STACKS`
(`host_look.py`), else `other`: on app hosts the stack is a tenant's slug, which never reaches the
public log. The journald tag may carry a pid (`branchleft-deploy[1234]:`). The message is never
printed. `DEPLOY_REFUSAL_WORDS` in `host_look.py` holds one pattern per distinct message the wrapper
can raise, and `other` is any text no pattern matches. Two raises with the same text share a word
(`login_needed`), and a raise that only adds a prefix to another's message carries that message's
word. `DeployRefusalTests` reads every raise in the wrapper's source and holds each to a word, so a
new raise without a pattern fails the tests. A rollback line is not a refusal and is not counted.

The same check reads the jump hosts' key file (the named read `jump-keys`) and prints the
controller's line of it, and nothing else of the file: `jump_keys_state` (`ok`, `absent`,
`unreadable`, `not-regular` or `too-large`; every host but edge1 and edge-t has no such file, so
prints `absent`), `jump_controller_key_lines` (how many lines of the file hold the controller's
key, found by the SHA256 fingerprint of each line's key, computed here; the other keys' lines are
never looked at beyond that), `jump_controller_key_fingerprint` (only when a line was found, and
only ever `CONTROLLER_FINGERPRINT`: the schema accepts no other), `jump_controller_key_permitopen_count`
and `jump_controller_key_permitopen_N`: each `permitopen` option of those lines, as a label from the
closed table `PERMITOPEN_TARGETS` (`edget:22`, `appt1:22`, `dbt1:22`, `micros1:22`), else `other`; an address, a
port outside the table or a name is never printed. Options are read as sshd reads them: a
`permitopen` inside another option's quoted value is not a target. The expectation: on edge1 the
controller's line has one target, `edget:22`; on edge-t, three, `appt1:22`, `dbt1:22` and `micros1:22`; any `other`,
or a count that differs, is the controller's key reaching more than the design says. A test holds the
table, the file path and each host's expected destinations equal to the role's variables and the two
jump hosts' owner variables. This is the file's `permitopen` set, not what sshd effectively allows
(a `Match` block or another file could still narrow or widen it); `ssh-effective` and the role's own
read-back cover the rest. The first and last entry times are the earliest and the latest of the
window, whichever order `journalctl` lists them in (`JournalReachTests`).

`controller-pass` also prints `readable_approvals`: the count the provisioning controller prints on
each database-backed pass (`{"readable_approvals":N}`, the rows of the approvals table its database
role can read), or the word `unreadable` when it could not read them. It is the latest such line in
the controller's journal. A number is a non-negative integer of at most nine digits; anything else
(text, a boolean, a negative or fractional number, an object) is refused, never printed, and counted
in `fields_rejected`. No line, row, id, tenant or database message is printed. A journal with no such
line prints no field (a controller that does not print it yet).

`controller-pass` also reads the portal database once, by `docker exec` of a fixed `sh -c` script into
`control-plane-db-1` (the one `docker exec` the look runs; `PORTAL_DB_ARGVS` holds it by exact match).
The script passes the password by its variable name inside the container, asks the server for a
read-only session, and prints one line that is read, never shown: `database_migrations_applied` (the
count in drizzle's migration table), `database_migrations_last_applied` (its last UTC time), and the
flags `database_approval_table`, `database_controller_role` (`portal_controller`) and
`database_controller_login` (`portal_controller_login`). drizzle keeps no migration names, only a
hash and a time, so names cannot be printed. Any other answer prints `database_status: unreadable`
and nothing else.

`backup-status` (ops1) is one named read, no command: the two metric
files the control-plane backup program writes in `/var/lib/branchleft/backup-worker-exporter`. It
prints the metric file states, the UTC times of the last `shipped_offsite` and `verified_on_host`
stages, the age of the newest stored copy in whole hours (`backup_shipped_offsite_age_hours`), the
sha256 of that stored copy as the program recorded it (`backup_shipped_offsite_sha256`, `none` when
not recorded: the ciphertext's digest, not a secret), the
last failure time, and `backup_failed_after_last_ship`. A file that is not `ok` prints its state word
and no time. The program records no restore or offsite-check result on the host, so none is printed.

`resources` (any host) is one named read, no command: `/proc/meminfo` and `statvfs` of `/`,
`/var/backups` and `/var/lib/docker`. It prints `mem_total_mib`, `mem_available_mib`, `swap_total_mib`
and `swap_free_mib` (MiB), and for each filesystem its `_total_mib` and `_free_mib`, where free is the
space an unprivileged user may use. A value that cannot be read, and a path that does not exist, prints
`absent`; no path is printed. `/` is allowed for this read alone.

Second batch, the same rules (no new check name). `delivery` (demo1) prints `demo_content_volumes`,
`demo_content_media_files` and `demo_content_media_capped`: the file count under `images`, `media`
and `files` of each `ghost-<slug>-content` volume's data (a `size` directory under `images` left out,
links never followed, a walk stopped at 200000 entries says so). On demo1 those volumes are the demo
slots'; on other hosts the count is of their tenants' media, as a number. `files-sha256` and
`delivery` add `sha256_unit_file_health_router`. `unit-status`
prints, for each slot of the demo host, the load, active and sub state of its two colour units and
its health router, and `slot_N_colour_X_health`: one loopback GET of the router with the colour's
upstream header, answered `200`, `503`, `404`, `other-status`, `refused`, `timeout` or `error`. The
GET is the only traffic; nothing is started, changed or sent a body. `journal-ssh` and
`controller-pass` add `journal_ssh_accepted_from_<kind>` (`private`, `loopback`, `public`,
`link_local`, `other`): accepted logins counted by the kind of their source address, never an
address. `controller-pass` adds `entry_owner_first_result`, `entry_owner_last_result` (`done`,
`failed`, `refused`, `none`) and `entry_owner_last_reason` (a closed word, else `other`) of the owner
verb in the app host's journal.

Not shown by any field, by design: a tenant's active theme (it is a row in the tenant's database, which
no read-only look opens), the report of the demo host's secret-holder scan (the scan runs inside a
gated apply and keeps no report file; the look cannot rerun it, because it reads file content for
secrets), the permit list of every key but the controller's on the edge (only the controller's line of
the jump key file is read, by `journal-ssh-keys`), the demo
gate and the edge's unit (neither has a unit name in the delivered code yet), the export directory of
a promotion (an operator's `--dest-dir`, not a fixed path), and a growing or killed process's behaviour.

**Third batch, the same rules (no new check name, so the workflow's menus are unchanged).**

- `container-health` prints `volumes_listed` and `volumes_other` (volumes of any other name are
  counted and never named), and for each of the demo host's seven slots `slot_N_data_present` and
  `slot_N_content_present` (booleans for the fixed names `ghost-demo-<30001+N>-data` and
  `ghost-slot-<N>-content`), and `slot_N_<data|content>_state`, `_files`, `_dirs` and `_links`: the
  entries of that volume's data by kind. Never a name or a content. A slot reset is seen as the
  counts before and after it. The one `docker volume` command is the listing of names (`VOLUME_LS_ARGV`),
  allowed by exact match; every other use of the word stays refused.
- `container-health` prints `containers_node_env_checked` (containers that carry a `NODE_ENV`
  entry; a container with none, a sidecar say, is not counted), `containers_node_env_production`
  and `containers_node_env_production_all` (true only when at least one is checked and every
  checked one is `NODE_ENV=production`). It reads through `NODE_ENV_FORMAT` alone: the range over
  `.Config.Env` prints only the fixed words `env-key` and `env-production`, never an entry, a name
  or a value. `INSPECT_FORMATS` is not widened; `{{.Config.Env}}` stays refused.
- `unit-status` prints `tenant_routers_colour_a_answering` and `tenant_routers_colour_b_answering`
  (counts of claims whose router answers 200 when each colour is named) and
  `tenant_routers_no_colour_refused` (true only when there is a claim and every claim's router
  answers 503 to a GET that names no colour; false with no claim or an unreadable one). Counts and
  booleans only. The colour probe is `TenantColours`, which reads the same register as
  `TenantRouters` (`_read_register`) and sends only GETs.
- `container-health` also prints, for ops1's portal stack, `portal_stack_<service>_running` and
  `portal_stack_<service>_digest` for the four fixed containers `control-plane-<service>-1` (`portal`,
  `console`, `provisioning`, `zitadel`; `NamedContainers`, one `docker inspect` of the reference each was
  started from, of which only the `sha256:` digest is kept, the name never), and for the first three
  `portal_stack_<service>_matches_pin`: true when that digest is the pin the deploy wrapper recorded
  from the owner's `control_plane_app_image` (`portal_stack_pin`, read from the pin file like the
  demo image pins). `portal_stack_other_containers` counts every other running container and names
  none; none is inspected. zitadel's own pin is in the stack's compose file, not the owner's inputs,
  so it prints a digest and no match. The migration is a one-off run with no standing container.
- `container-egress` (`EgressProbe`) prints, for each of the first eight running containers
  (`container_N_metadata`, `container_N_private`, `container_N_database`), one word per TCP connect
  made from inside that container's network namespace: `connected`, `refused_or_dropped` with its
  reason (`refused`, `timeout`, `error`), or `not_tried` with why (`no-namespace`, `tool-missing`,
  `no-private-address`, `no-database-address`). The targets are the metadata address
  169.254.169.254 port 80; the database host from `/etc/branchleft/policy-db-host` on the policy's
  database port (the database connect); and that same host on ssh, port 22, as the peer. The peer
  is tried from the container only after the host reaches it itself. A container's connect to 22
  is refused by the subnet drop (the policy admits a container to the database port alone); the
  database host's own listener rule admits appt1 to the database port alone and does not touch 22,
  so whether the host reaches 22 is left to its sshd and the default INPUT policy. The namespace is entered with `setns(2)` in a forked child, so the
  look's own namespace is unchanged; the look runs as root through its one sudo grant, which is
  what that needs. Nothing is sent, no container is started, and no address, name, pid or port is
  printed. `containers_probed`, `containers_omitted` and `egress_listing_exit` complete it.
  `container_egress_ok` is `yes` only when every probed container's database connect succeeded (the
  control) and neither the metadata nor the private connect did; `no` when either connected; else
  `unknown` (no container, a failed control, or a probe not tried).
- `image-digests` prints `image_pin_mail_spool_digest` and `image_pin_sidecar_digest`: the one digest
  each pin file names (`/etc/branchleft/mail-spool.image.env`, `/etc/branchleft/demo-sidecar.image.env`),
  never the image name, and `image_pin_<name>_loaded`, true when an image on the host has that digest as
  its digest or its id (a containerd image store lists an image by its manifest digest as its id).
  Compare the digest with the pin in the role's defaults. It also prints `registry_config_status`
  (`present`, `absent`, `unreadable`, `not-regular`) and, when present, `registry_config_bytes` for
  root's docker client configuration, by `lstat` alone: the file holds registry credentials once a
  login was made, so it is never opened and no credential, registry or entry count is read. A host
  that never logged in to a registry reads `absent`; a file that is there is for the owner to look at.
- `delivery` and `files-sha256` add digests of the files the signed push puts on demo1, each a byte
  copy of a file whose sha256 the roles pin (`demo1_build_release_files` and
  `demo1_egress_spool_files`): `sha256_demo_sidecar`, `sha256_demo_health_router`,
  `sha256_demo_egress_script`, `sha256_unit_file_demo_egress`, `sha256_mail_spool_compose` and
  `sha256_demo_release_<name>` (read through the `current` link of the release directory, the one
  exact directory added to `DIGEST_DIRECTORIES`). A digest equal to the pin says the file arrived
  from the signed commit.
- `controller-pass` adds `entry_owner_lines` and, for the last 20 owner-verb result lines of the app
  host's entry point, in the order logged, `entry_owner_N_at` (UTC), `entry_owner_N_result` (`done`,
  `failed`, `refused`) and `entry_owner_N_reason`: the closed word after `reason=` or `step=`
  (`program-missing`, `owner`, `container-not-running`, ...), `none` for a done line, `other` for
  any word outside `ENTRY_REASON_WORDS`, which a test holds equal to the entry program's own words.
  `controller-pass` also adds `owner_created_lines` and `owner_created_newest`, the owner step's own
  success line (`verb=owner ... result=done`, as the entry program logs it through syslog) in the
  last 30 days of the entry journal: the count, and the UTC time of the newest. The read takes at
  most 500 lines; a read that fills the bound answers `beyond-reach`, never zero, and a read that
  failed answers `unreadable`. `owner_created_newest` is `none` when no line is in the window.
  No line, slug or name is printed. The count shows the entry program's result (`verb=owner ...
result=done`), not the owner script's own answer: its `created` flag goes back in the verb's reply
  and is in no journal. The journal's own start is not read: `beyond-reach` is decided by the
  500-line bound alone. `owner_created_*` sits beside `entry_owner_lines` on purpose: demo-tenant's
  owner step was early in December, outside the last 200 lines that `entry_owner_lines` reads.
  Never a slug or a line's text.

**Fourth batch: the health collector's journal (a new check name and two listed units).**

- `journal-health` (ops1) is the `journalctl -u branchleft-health-collect.service -n 200` read, like
  the other journal checks, and prints the usual `journal_health_*` counts and first and last entry
  times. From the collector's own `health: run done: recorded=N unknown=N left_out=N failed=N` lines
  (one per run, once a minute when its timer runs) it also prints `journal_health_runs`,
  `journal_health_last_run` (UTC) and the four counts of the last run as
  `journal_health_last_recorded`, `_unknown`, `_left_out` and `_failed`; and
  `journal_health_tenants_recorded`, the count of the per-tenant `recorded` lines. A run that finds no
  tenant placed writes no `run done` line, only `the portal places no tenant on a host: nothing to
read`; it is counted as `journal_health_idle_runs` with the UTC time of the last one as
  `journal_health_last_idle_run`, and is not a recorded run. No tenant slug, address, version or reading
  is read out. A run line must be exactly the collector's, so a line that carries anything more is not
  a run. `branchleft-health-collect.service` and `.timer` join `UNITS`, so
  `units` and `unit-status` show whether the timer is active and the service's last result. The
  collector reports what it wrote; this look does not read the database.

**Failed units by name (no new check name).** For each failed unit `units` prints `failed_N_unit`, `failed_N_since`,
`failed_N_result` and `failed_N_exit_status`. A unit on the closed list is named; one the operating system's packages
installed is named by its unit file, so an instance shows as `foo@.service` and never says what it stands for. A unit
file of the estate's own on no list may carry a site's name and shows as `own-unlisted`; one with no such file shows as
`no-packaged-file`. The command is one fixed `systemctl show` of the failed units: no unit name goes into it.

**Fifth batch: the backup, binlog-pull and warm-up units (no new check name).** `branchleft-binlog-pull`
(service and timer), `branchleft-control-plane-backup` (service, timer and its `-failed` unit),
`branchleft-backup-worker` (service and timer, the nightly customer backup) and
`warmup-controller` (service and timer, the stage controller's timer too) join `UNITS`. `units` and
`unit-status` then show whether each timer is active and each service's last result, through the
existing `systemctl is-active`, `status` and `list-timers` reads. Nothing is started, stopped or read
from the units' files.

**What bounds it.** The sudoers grant is the one program with no argument (`SUDOERS_LINES`), so the
look account can run nothing else as root, and the program accepts one check name and nothing else
(`parse_request`). The workflow's menus are a convenience in front of that, not the control.

**Owner steps, once.** Create the environment `host-look` (deployment branches: `main` only; no
required reviewer), with the secrets `HOST_LOOK_KEY` (the look private key) and `HOST_LOOK_TARGETS`
(one JSON object, host name to `user@address`). The jump and known-hosts secrets are the repository
secrets the delivery already uses. On each host the `host_look` role makes the look account `ansible-look`
(its own account, never the pipeline account, so the look key can never run a check or an apply), its
one-program sudoers grant (`SUDOERS_LINES`), its one key line (`KEY_OPTIONS`, once the owner puts the
public key into the role's `host_look_public_key` default), and delivers the program to
`/usr/local/sbin/host-look`. The `HOST_LOOK_TARGETS` addresses name `ansible-look@address`.

**Sabotage.** `test_host_look.py` runs each refusal against a stand-in with the guard removed (the
write or the outside input goes through, red) and against the real guard (refused, green); the same
for the field schema and the client's filter, with a planted tenant id, address and secret path.

## restore_order.py: the order of a restore of many sites

    restore_order.py plan --tenants FILE --dumps FILE [--window-days N] [--now TIME]
    restore_order.py run  --tenants FILE --dumps FILE --command-json WORDS [--window-days N] --execute

For a host or database loss. `--tenants` is a JSON list of `{slug, plan}` read from the tenant
records; `--dumps` is a JSON list of `{slug, key, taken_at}` from the bucket listing. Each site's
dump is its newest one taken inside the restore window and not after now. The plan lists
Professional sites first, then every other plan, each group by slug, so the order never follows the
input order. A plan the tool does not know restores after Professional. A site with no dump in the
window is printed as `unrestorable`, never dropped, and the exit is 1.

**The window is a parameter.** `--window-days` takes 1 to 365 and defaults to
`DEFAULT_WINDOW_DAYS`, 7, the point-in-time promise that runs today. A longer window for
Professional is the owner's to decide; when it is decided it is passed here, not edited into the
tool.

**What it does not do.** It restores nothing itself, reads no tenant record, no bucket and no
secret, and opens no network connection. `run` without `--execute` prints the plan and stops. With
`--execute` it runs the operator's command once per site in plan order, with `{slug}` and
`{dump_key}` filled in one word at a time and no shell. A site whose command fails is reported
(`FAILED`, the exception's class only) and the next site still runs; the exit is then 1. The command
is the one-site restore (`db/recovery/restore_drained.py` in `branchLeft/ghost-platform`, staged by
the `backup_worker` role); wiring a host to call this tool is a separate change.

**Sabotage.** `test_restore_order.py` runs the ordering test against a stand-in that sorts by slug
alone (the Professional site is not first, red) and against the tool (first, green). The tests also
hold the default window to 7 and a wider window to be a parameter, not a constant.

## health_gate.py: is the host healthy after a release?

    health_gate.py --mode apply|step|return|check --commit SHA --manifest FILE --state-dir DIR
                   [--tenants-file FILE]

Runs on the host, from the checkout being applied, after a release. The pull program calls it only on a
host whose `pull_trigger_health` is `report` (see `ansible/roles/pull_trigger/README.md`, "The health
report"), and it writes the answer to its log and changes nothing else. No host sets that yet. Standard
library only, no network.

**The answer.** Standard output is exactly one line, `health=green|red|known-red count=N`. Only
`health=green` with exit status 0 is healthy: a missing line, a usage error, a timeout, a crash or
an answer the gate cannot read is never green. `--help`, a mistyped option or a missing one prints
nothing on standard output (argparse's usage goes to standard error) and exits 2. Exit status: 0
green, 10 known-red, 30 red, 20 refused (`--mode check`: the gate never runs in a plan, prints
nothing and touches nothing), 2 usage. `count` is the number of new reds for red, the number of
known reds for known-red, 0 for green. Every name goes to the journal (syslog tag `health-gate`), a
tenant stack only as `tenant#INDEX`.

**How it judges.** The gate reads what the host must be running from the manifest, and reads the host
through one small interface (systemctl, the compose and Docker reads, the socket table). Green needs
three good reads in a row and sixty seconds in which no restart count rose above its value at the
first read. A line of host output the reader cannot parse is red.

The baseline is the red set held in the host's last-good record, never the host as it is now. A red
is `known-red` only if the record holds the same name and the same failure signature. With no
record every red is red. A compose instance or timer the record holds and the host lacks now is red
unless a committed removal list (or, for a tenant stack, the file `tenant_compose` writes) names
it, as is a unit, a port or any name the record holds that the new manifest no longer lists.

The verdict is stored per commit when the host was really observed; a stored red is never turned
green, and a stored green is replayed only while the last-good record names that same commit. A
return re-reads the host, never lifts a stored red, and records only the commit the record already
names.

**The manifest** (`--manifest`, JSON, schema 1, unknown keys refused), repo-public names only. It
is read without following a link, at most 1 MiB, and only if no one but its owner can write it. An
empty manifest (no unit, timer, compose instance and port) is refused, since it would pass any host.

- `schema` (1), `host` (a short name), `tenants` (true where the host runs tenant stacks).
- `units`: services that must be active. `timers`: `{timer, service}` pairs, the timer active and
  the service's last run not failed. `ports`: TCP ports that must be listening.
- `compose`: `{instance, services}`, one `branchleft-compose@INSTANCE` unit active and each listed
  service running and not unhealthy (an empty list judges every container of the instance).
- `removed`: `{compose, timers, units, ports}`, all four lists required (they may be empty): the
  committed list that lets a name the record holds be gone from the manifest. A removed name may
  not also be declared.
- `window_seconds` (optional, 70 to 120, default 120): how long reads may go on while looking for
  the quiet minute and three good reads.

**What it reads, and what is red.** One small interface (`Reader`) over `systemctl show`,
`systemctl list-units`, `docker ps` and `docker inspect` by compose project label,
`docker compose config --services`, and `ss`; the tests use a fake and the real one is
`SystemReader`. Red: a declared unit, timer, instance or service missing, not active, failed,
unhealthy or not running; a port closed; a failed unit nobody declared; a failed compose unit
nobody declared (an undeclared stopped one is ignored); a restart count that moved; and any line
of a `systemctl` listing the reader cannot parse (for example a failed unit whose name has an
escaped character), which is counted and named only in the journal.

**Tenant stacks** are the file `tenant_compose` writes (`--tenants-file`, default
`/etc/branchleft/tenant-compose-desired.json`): JSON `{"schema": 1, "slugs": [...], "removed":
[...]}`, root-only. Where the manifest says the host has tenants, a missing or unreadable file is
red; otherwise it is not read. An instance is good only when every service its compose file
defines (read by Compose itself from the stack's directory) has a container that is running and
not unhealthy. A container that exited 0 is good only where that service's restart policy is
`no`; a service defined and never created is red; a compose file that defines no service is red.

**Green** is three good reads in a row, five seconds apart, after a fifteen second settle, and at
least 60 seconds with no restart count above its value at the first read after the settle. Any
change of a count starts that minute again (the new value then holds), so a unit that restarts
every 20 seconds is red though no two reads in a row catch it twice. A red read starts the count
of good reads again; the window ends the reading, and a window without both is red. The whole gate
has 150 seconds (the program that asks it stops it at 170, so it ends with its own answer first). Each read is a command in its own process group and is killed with it when its
time is spent; the real entry also arms a signal backstop just past the deadline that answers red
and leaves. A timeout is red. **A service that restarts less often than once a minute is not
seen**: one that restarts every two minutes can pass.

**The record** is `DIR/health-record.json`, one root-only file, written whole and durably (a
synced temporary file renamed over it) and only for a green or known-red verdict:
`{"schema", "commit", "red": [{"name", "signature"}], "present": ["compose:X", "tenant:X",
"timer:X", "unit:X", "port:N"]}`. `present` holds every unit, timer, compose instance, tenant
stack and port the release judged. The baseline of a release is the record's `red` set and
nothing else, never the host as it is. A red is `known-red` only with the same name and the same
failure signature (a unit's is `ActiveState.SubState.Result` and its exit status); with no record
every red is red; a damaged record is red and is left alone. A name in `present` that the new
manifest no longer judges, or the host lacks now, is red (`absent`, never known) unless `removed`
or, for a tenant stack, the tenant file's `removed` names it. So a release cannot hide a break by
dropping the thing from its own manifest.

**The verdict** is `DIR/health-verdicts/COMMIT.json`, written before the record. A red that was
seen on the host is kept: asking again about that commit gets the same red, so a cut session
asked twice cannot turn a red green. A red that is the gate's own trouble (an unreadable manifest
or record, a timeout, a crash, a return to a commit the record does not name) is answered red but
not kept, and the commit may be judged again. If a run ends in a timeout or an unreadable read and
its latest complete read was red, that red is kept with the trouble; a red seen early and followed
by complete good reads is a slow start and is not. A stored green or known-red is replayed only
while the last-good record exists, reads cleanly and names that same commit; otherwise the host
is judged again, and the older verdict of that commit is deleted before the new judging starts (if
the deletion fails the answer is red), so a crash, timeout or kill later leaves nothing to
replay. The verdict is written first and the record second, so a write that fails between
them (a full disk, a kill) leaves a green no record names, which is never replayed. `--mode return`
reads the host again and never lifts a stored red, and it records last good only for the commit
the record already names; a return to any other commit is red and records nothing. A damaged
verdict file is red. Files are mode 0600 in a directory of mode 0700 owned by the user running the
gate; a link, another owner or any group or other bit is refused. One file lock serialises the gate.

**Standing faults: strict, and no way to admit one.** A host with a fault that was there before
the gate (a failed unit, a closed port) is red until the fault is fixed; only a record already
holding the same name and signature makes it known-red, and no flag or file admits one. So before
the pull program acts on the answer, the gate runs on each host in **report-only mode** (called
after an apply, its answer logged and ignored), so standing faults are found and fixed first.

**For the wiring change** (the pull program calls the gate): call it only after an apply of that
exact commit succeeded; treat anything other than exit 0 plus the exact line `health=green
count=0` as red; ask again at most once; put the manifests and their `removed` lists under
CODEOWNERS, since a release that edits its own manifest chooses what is judged; and measure, on a
real host with tenants, how long `docker compose config --services` takes per read, reading it
once per run instead if it is slow.

**How the record fits the pull program.** The pull program keeps `last-good` in the same kind of
private directory, but as a bare commit it captures when the _next_ apply starts, from a release
that proved itself with a clean second pass. The gate's record is written at the end of an apply by
the gate, holds the red set and the present names, and is a separate file; the pull program does
not read it and the gate does not read `last-good`.

**What a container run cannot show here.** The `docker` and `systemctl` argument lists and the
shape of what they print are read from the tool's own tests with canned answers; the pattern
`ansible/patterns/health_gate` runs the gate against a real systemd. `docker compose config
--services` run from the stack's directory with its image pin file is not run against a real
tenant stack.

**Sabotage.** `test_health_gate.py` breaks one mechanism at a time and requires the test that
guards it to go red: a baseline read from live state, a vanished tenant stack ignored, a hung read
left running, a re-ask that reads again, a name on standard output, one good read counted as
green, a baseline that compares names only, a crash loop passing on three reads, unreadable lines
dropped, a green replayed with no record naming it, a return that records another commit, a clean
exit counted good whatever the policy, only the containers that exist judged, a manifest that
hides a break or is empty, help on standard output, a manifest read through a link, and a crash
kept as a permanent red.

## service_register.py: the check of the service register

    service_register.py check [--register FILE]
    service_register.py hosts [--register FILE]

Checks `ansible/service_register.yml` and prints each host's computed protection. It reads the
inventory, the playbooks and the workflows and changes nothing. The fields, the rules and the way a
service goes live are in `docs/service-register.md`.

## health_lists.py: do the health lists match what the roles deliver?

    health_lists.py check [--units FILE --round-trip OUTCOME [--if-present]]

Each host has a list, `ansible/tools/health/HOST.json`, in the schema `health_gate.py` reads (the reader
is imported, not copied). `ansible/tools/health/explained.json` says why a unit or compose stack that a
role delivers is not in its host's list, with the file the reason rests on. The check reads each
host's roles (`ansible/checks/host_roles`), the unit files those roles ship and the unit and compose
names in their tasks, variables and handlers. It exits 1 and names the host, role and name for: a
delivered name neither listed nor explained; a listed or explained name that no role delivers; a name
both listed and explained; an explained file that is missing. With `--units FILE` (a container's
`units.json`) it also goes red for a unit or timer the container shows active that the list does not
name.

In the nightly round trip, each leg of `.github/workflows/host-roundtrip.yml` runs
`health_lists.py check --host HOST --units units.json --if-present --round-trip OUTCOME` after its round
trip, whatever the round trip found, since its red is about going back and this is about the list. The
output goes to the job log and the job summary alike (`tee -a`, with `pipefail`, so a red fails the
step), headed apart from the round trip's. Its first line says what was judged, by counts only: how many
active units and timers the container shows, how many the list or the explained file covers, and how many
are new. A container with no active unit or timer compared nothing and is red. With no `units.json`, the
step stays green and says the comparison was not made only when the round trip did not succeed; when the
round trip succeeded and wrote none, it is red. A host with no list (micros1) is said to be not compared.
The units file is judged only for its own host: a file for another host, an empty file, or one with no
`units` list goes red.

The container's units are read as the round trip's `units.json` writes them: the units the newer release
left that the prepared container did not have, or had in another state. A unit active before the first
apply and still active after is not in the file, so it is not judged. A unit the container shows active
that the list does not name is red and named only when a role of the host delivers it; otherwise its name
is withheld, because the log is public and such a name can be a tenant's, and the summary says how many. An instance of a template that a role delivers (`X@N.service` with `X@.service` shipped) is shown as `X@(withheld).service`, with the count of its instances, unless the repository names that instance literally.
A listed name the container does not show active is not red: the container starts no compose stack and
skips some role and host pairs, so the run prints one note with the count.

It also refuses: a listed instance of a template (`X@N.service`) that no role of the host names
literally or names as `X@{{ ... }}`; a oneshot listed under `units` whose shipped unit file lacks
`RemainAfterExit=yes`; and an explained entry whose reason begins `off on HOST:` while a role of that
host starts the unit in a task with no `when`. The third rule reads literal unit names only, so it
does not see a start whose name is a variable; a role that starts an explained unit that way is not
caught.

What it does not read: names in comments, names a task computes, the system's own units (docker,
nftables, ssh), `.path` units, because the gate's schema holds only services and timers, and the
Docker label key `com.docker.compose.service` (a label, not a unit). The stack template
`branchleft-compose@.service` is not a delivery of any one role.

### Timers whose last run is not read

A timer in a host's list may carry `"last_run": "outside"` (any other value is a manifest error).
For such a timer the gate reads its last run no further than its service being loaded. The check
refuses the key unless this table names the timer and why. The check reads the timer names from it.

| Timer                  | Why its last run is not read                                                                                                                                                                                                                                                                                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `snds-collector.timer` | Its service exits non-zero on any run where an outside SNDS feed is down, so a failed last run says nothing about the host. Its health file (`snds_collector_health.prom`) and the alerts `SNDSCollectorFailing` (last run failed for an hour) and `SNDSCollectorStale` (no success for 36 hours), in `hetzner/monitoring/stack/prometheus/alerts.yml`, report the feed. |

Premises the lists rest on, read from the roles and owner inputs today:

- `ops1`, `control-plane`: `portal`, `console` and `provisioning` carry `profiles: [apps]` in
  `ansible/roles/control_plane/files/stack/compose.yml`. No role or owner input in the repository
  sets `COMPOSE_PROFILES`, so those three services start only where the stack's environment file
  carries it, which no role writes. Where it is absent they stay down and the gate reads them
  inactive. The list names them regardless.
- `ops1`, `ports: [8303]`: the status page publishes its port on the listen address its role sets
  (`status_page_listen_address`). The gate reads `ss -ltn` and matches the port alone, whatever the
  address. The status page's compose project is started by its role with no unit, so no list names
  it; the port stands in for it.
- `app1` and `appt1`, `"tenants": false`: nothing in the repository writes
  `/etc/branchleft/tenant-compose-desired.json`, and the gate reads a missing file as red. Set this to
  `true` in the same change that makes a role write that file. Until the file exists, the gate does
  not see a stopped tenant stack on appt1.
- `dbt1`, `exporter-account`: a long-running compose service (`restart: unless-stopped`, and its
  program ends in `sleep infinity`), so it is listed with the other two services.
- `edge1`, `branchleft-firewall.service`: a oneshot with `RemainAfterExit=yes`, enabled by
  `edge_firewall` and wanted by `branchleft-nat.service`, which the role starts on this host.
- `edge1`, `snds-collector.timer`: listed with `"last_run": "outside"` and its service. The timer must
  be loaded and active and its service loaded; that service's failed last run is not a finding,
  because its row in the table below gives the reason.

When a role gains or loses a service, change the host's list (a unit or timer, or a compose stack
with its services) or add or remove an explained entry with its reason and file, then run the check.
Both files change in the same pull request as the role. Nothing on a host reads these lists yet: no
tool writes a host's manifest from them, and `health_gate.py` runs on no host.

## host_roundtrip.py: is a commit pair returnable for a host playbook?

Applies one host playbook's whole role list in a container three times and compares the result
with a second container that only ever had the older commit. A result describes the playbook as
applied in a container; it is not a statement about a machine. The playbook's host name may have no
delivered host behind it (`micros1` has none today), and the printed header reads
`playbook NAME (container):` and `result.json` carries `"subject": "playbook-in-container"` so a
record that copies the verdict cannot lose that. It decides nothing by itself: it prints
`clean`, or each difference by name, or `not proven` with the reason, and what a container cannot
prove.

    host_roundtrip.py --host micros1 --older OLDER --newer NEWER [--out DIR]

`--interrupt notify` is the interrupted case: the newer apply is stopped just after the first changed task that notifies a handler, before any handler runs, then the older is applied again and compared as above. The pending names it prints are the `notify` values as written, which may be a `listen` topic rather than a handler name.

Result and exit code:

| Result                                               | Exit | Means                                                                                                                                                                                                 |
| ---------------------------------------------------- | ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `clean`                                              | 0    | four complete captures were compared and matched, and the newer release changed something on this host                                                                                                |
| `clean (newer release changed nothing on this host)` | 0    | the same, but the newer apply changed no task and no captured name, so this pair says nothing about whether a task change returns cleanly; it is a distinct value and not evidence of that            |
| `leftover`                                           | 1    | each difference is named (`left behind`, `missing after return`, `differs`)                                                                                                                           |
| refused                                              | 2    | an input was refused before anything ran (a commit, a scenario, a remote `DOCKER_HOST`, another round-trip container)                                                                                 |
| `not proven: REASON`                                 | 3    | anything else: an apply failed, a capture failed or was empty or partial, the probe crashed, any uncaught exception, or the commit range changes a skipped role (`release changes skipped role NAME`) |

`clean` is printed only when four complete captures were compared. A capture is refused, never
read as empty, when a command it runs exits non-zero, times out or prints what cannot be parsed,
when a directory or file cannot be read, when a section (units, packages, files, accounts) is
empty, or when the state lacks what every host has (`user:root`, `file:/etc/passwd`, systemd, and
a minimum number of files, units, packages and accounts).

Both commits are checked out as detached worktrees of `--repo`; nothing in the checkout changes.
It runs on this machine's Docker only (a `DOCKER_HOST` that is not a local socket is refused) and
refuses to start while another round-trip container exists, so one container runs at a time.

Per run: a preparing container is made from the image the role tests pin (read from
`roles/host_baseline/molecule/default/molecule.yml`) and given the host's stand-in play. A snapshot
of it (`docker commit`) is taken before any apply and the preparing container is removed. Neither
side is the preparing container: A and B both start from the snapshot, so both share one prepared
state, a package mirror that moves between two prepares cannot show as a difference, and both go
through the same boot. (A container booted from the raw image runs systemd's first-boot units, the
ones that run when `/etc` or `/usr` is newer than their stamp, and generates sockets such as
`sshd-unix-local.socket` that start only at the next boot; a container booted from a snapshot does
neither. When A was the preparing container and B the snapshot's, five units read as different
between two equal hosts.) A then gets the playbook at the older commit, at the newer, and at the
older again, with the state captured after each. B gets the older commit only. The result is A
after the return against B. Before each capture the container is settled: `systemctl
is-system-running --wait` has answered `running` or `degraded` and `systemctl list-jobs` is empty,
and a container that does not settle in two minutes is `not proven`. Both sit on one Docker network
in the estate's private prefix with one fixed address, so a role that binds the private address
writes the same text in both. The snapshot holds the filesystem, not running processes: a service
that was started but not enabled before the snapshot is stopped in both.

Before every capture, on every side, the container is also brought quiet: each armed timer is
stopped (and named in the capture as it was), the unit of each timer set by time elapsed
(`OnActiveSec=`, `OnUnitActiveSec=` and the like) is run once to completion, and the capture waits
until no unit or nested container is on its way from one state to another (its time starts after
the units have run). The units run in the order of their timers' names. Which kind a timer is comes
from systemd's own reading (`TimersCalendar`, `TimersMonotonic`), and a timer that cannot be read is
`not proven`. Without the run, a timer that fired after the first capture had written its file on
the container applied three times and not on the control applied once, though the two are equal
hosts. A timer set by the wall clock only (`OnCalendar=`, such as the package index refresh) is not
run: its time does not depend on how long the container ran, and its unit would change the
container. A timer set by both is `not proven` and named, because its unit cannot be run on every
side without knowing it leaves the container as it was, and leaving it would let its elapsed part
fire on one side only. A file a newer release's own unit
writes is still named when the return left that unit behind and the control has none. A unit that
exits non-zero is captured as failed; one that does not finish in five minutes is `not proven`.

The playbook is the host's real one at each commit. A role the container cannot run is left out of
a copy of it, by name, and printed as "not proven"; no role is edited and no task is faked. The
run first reads what reaches each skipped role (`skipped_reach.py`): a skipped role is applied on
neither side, so a change to it cannot show, and a pair that changes any path in its reach is `not
proven: release changes skipped role NAME via PATH` before any container starts. The reach, read
at both commits, is:

- the role's directory;
- the target of every tracked symlink held in it (a role's `files/stack` leads out of the role),
  and of every link held in a directory reached that way (links to links);
- each path its payload files (`files`, `templates`, `defaults`, `vars`, `tasks`, `handlers`,
  `meta`, `library`) name, including `ansible/patterns/...`, read as written, relative to the file,
  to the role and to `ansible/`; a line that starts with `#` is not read;
- the directory of each role it pulls in by bare name (`include_role`, `import_role`, a `meta`
  `dependencies` entry, with or without a collection prefix), and of each role those pull in, and
  of each role that pulls it in; a reference that is a template or a file that does not parse
  stands for every role;
- the shared module and plugin directories (`ansible/library`, `ansible/filter_plugins` and the
  other `*_plugins` directories, here and beside the playbooks) and `ansible/ansible.cfg`;
- its entry in the host playbook with that entry's `vars:`, the order of the roles before and
  after it, and every play-level key but `roles` (`vars`, `vars_files`, `environment`, `become` and
  the rest);
- a changed top-level key of a file the play loads as `vars_files`, when one of the role's files or
  its entry names it or it starts with the role's own name; a file that cannot be compared key by
  key counts as reaching.

An applied role that no skipped role pulls in or is pulled in by, and a vars-file key no skipped
role names, are not refused by it.

What it does not follow, and what guards each: a value a skipped role takes from a variable another
role sets (the guard is the rule that a role's name is the prefix of every variable it reads, in
ansible/README.md: a key that starts with the role's name, or that its files name, is followed
here, and a variable read from another role's prefix is not); a fact another role sets on the host; the reach of a role it pulls in (that role's own
links and path names are not read: only its directory is); a link, or a path named, inside a
directory a link leads to (a file in a linked directory that names another path); a path built
from a template variable or a string join; a `#` line that is content of a file the role renders
(a comment in a template is skipped though the rendered file may keep it as a line that names a
path); and files named in a dynamic `vars_files` entry, which is refused outright.

A skipped role that one commit's host playbook does not have, but the other commit's does, is not
an error: it is skipped where it is present, and the result records `role note: NAME: role absent
at older` (or `newer`). A skipped role that neither commit's playbook has is still refused, which
catches a typo in the scenario. A host needs `host_roundtrip_scenarios/HOST.yml`: `skip_roles`, `capabilities`, `extra_vars`,
`excludes` (state-name patterns), `excluded_trees` and `names_only_trees`, each with its reason (an
item without one is refused), and optionally `HOST.prepare.yml`, the stand-in play that makes the
container look like the provisioned host (packages first boot installs, accounts it makes,
placeholders for the Docker daemon). Docker writes `/etc/hosts`, `/etc/hostname` and
`/etc/resolv.conf` per container, so a scenario lists them under `excludes` (micros1 does, because
no micros1 role manages them); a host whose role does manage one lists the rest and not that one.
A scenario may also carry `docker_expected: REASON` (the host runs a Docker daemon in the
container, so a capture that finds none or cannot query it is `not proven`) or `docker_stand_in:
REASON` (its Docker client is a stand-in with no daemon behind it, so the layer reads `absent`, and
a daemon, or a sign of one, is `not proven`), never both; see "The Docker layer". `nested_docker: REASON`,
allowed only together with `docker_expected`, starts the container with what a dockerd of its own
needs (five capabilities, seccomp, apparmor and system paths unconfined, one sysctl, volumes for
`/var/lib/docker` and `/var/lib/containerd`, four units that write the machine's kernel settings
masked) and never `--privileged`; it relaxes no comparison or exclusion, refuses a role that writes
a kernel setting, and a scenario without it starts exactly as before. With it there is no prepared
snapshot (a nested daemon's volumes and images are in volumes a snapshot does not carry): each
container boots the raw image and runs the stand-in play itself. `address: 10.20.1.N` gives
both containers the host's own address instead of the estate gateway's, for a role that refuses the
gateway's (app1's deploy policy does). When systemd does not settle,
the `not proven` line names the container's state and exit code, and the units with a job pending
or failed.

`result.json` and the text carry: the verdict and the reason, the differences, how many captures
were compared, the stand-in play, the roles applied, the roles skipped with their reasons, the
names of the tasks the newer apply changed, how many captured names the newer release changed,
every tree the capture leaves out or reads in part, every exclusion rule, what the Docker layer
was (`docker layer:` in the text, `docker_layer` in the JSON), and what a container cannot prove.
Schema 2 of `result.json` (`"schema": 2`) only adds keys, each described in the next section; no
key of schema 1 changed its name or its meaning, so a reader of the earlier file reads this one.

### Accepted gaps

A host listed here has no automatic return, and a result for it is never counted as a return
proven. The list is `ansible/checks/accepted_gaps.json`, one entry per host with its reason;
`ansible/checks/test_accepted_gaps.py` holds this section equal to it, holds the set of hosts to
the one named in the test, and fails when a host with an entry is counted as return-proven. A
host is added or taken off only by editing the list, this section and that test together. What
reads the list is described in `ansible/checks/accepted_gaps.md`.

- `demo1`: no automatic return; container apply and re-apply test only; a push-route return can
  be added later. Why: the host never fetches its release (a bundle of it is pushed to the host
  through edge1) and no return route exists for the push route.

### The runner guard: room, the pull, and whose fault a failure is

`host_roundtrip_guard.py` (standard library only) holds what keeps a hosted runner's trouble from
reading as a verdict. It changes no comparison, no verdict and no exit code; it only says more about
a result that is `not proven` already, and never excuses a `leftover`, a clean result or a result
whose captures were all compared.

- **Samples.** The runner's free disk (the lowest of the work directory and Docker's own data
  directory where this machine has one) and available memory, in MiB, are printed
  (`runner before older: disk free N MiB, memory available N MiB`) and written under `resources`
  at the start, before and after each apply (the stand-in play too), after a failed one and at the
  end. They are numbers about the runner, never anything read from a container.
- **The floor.** Before the pull and before each apply the disk must hold `DEFAULT_FLOOR_MIB` (3072
  MiB) free, else the run stops as `not proven: disk: N MiB is free before X, below the floor of
F MiB; the step was not begun`, before an apply can fail for want of space. `--min-free-mib` can
  raise the floor and never lower it (a lower value is refused, exit 2). A disk that cannot be read
  is a plain `not proven`, never an excuse. The canary pass is not held to the floor, so the real
  verdict and its ordering before the pass are unchanged.
- **The pull.** Before a container is made the pinned image is pulled once, by its digest
  (`docker pull`, no retry) unless that digest is already on the machine, and the seconds, the
  image's size on disk and whether it was already there are printed (`image pull: 14s, 412 MiB
(fetched)`) and written under `image_pull`. A nested pull inside a container is not measured.
  There is no retry in the tool: a pull that fails is classed below, and a caller that re-runs on
  the class follows the rule that comes after the list of what the class holds.
- **The class.** `failure_class` is `none` (clean), `leftover`, `not proven`, `world moved` (below)
  or `infrastructure`, with `infrastructure` naming one of the kinds below. `infrastructure` is given only to a
  `not proven` result that stopped before the comparison was complete, by the table below, and
  where there is any doubt the class is `not proven`. A job that retries on `infrastructure` retries
  a failed night, never one with a difference in it. `schema`, `harness_hash` and `scenario_hash`
  (sha256 of the harness files, the callback included, and of the host's scenario and stand-in
  play) say which tool and which scenario made the result, so a count of nights can restart when
  either changes. `return_changed_tasks` lists the tasks the return's own apply changed.
- **The world moved.** The returned container and the control container are applied minutes apart
  from package repositories that are not ours, so a repository can publish a release between them.
  When every difference is a package that the returned container still holds as its first apply
  left it (its first capture) and the control holds at another version, together with that
  package's own files (`dpkg -L` asked of the control), its `dpkg` bookkeeping files under
  `/var/lib/dpkg/info` and `dpkg`'s `status` and `status-old` held as the first capture had them,
  the result is `not proven: package world moved: NAME:ARCH VERSION (returned) / VERSION (control)`,
  class `world moved`, red (exit 3), and never clean. The differences stay listed and
  `world_moved` in the file names the packages and both versions, nothing else. It is a reading of
  doubt that only ever turns a `leftover` into `not proven`: one difference nothing explains, a
  package the newer release upgraded and the return left upgraded (its returned version is not the
  first capture's), a package on one side only, or a control that cannot be asked, and the result
  stays `leftover`. It is made before the canary pass, which is unchanged. The fix is to run the
  night again; the same repository state in both containers is not promised.

**The rule for any reader of the class.** `infrastructure` is a label on a result that is red
already. It changes no verdict and no exit code, and it must never excuse a run. A reader that acts
on it (a workflow that re-runs) may retry at most once, must report both runs, and must never call
the result excused or read a second `infrastructure` as anything but red. The table below is what
the runner's trouble usually looks like, not proof that the playbook did not cause it: a role that
chooses the server it contacts (a URL, a proxy, a hosts entry, an apt source or mirror, a registry
mirror) or prints a rule's text can produce a record that reads as infrastructure. No role in this
repository does so today, and `ansible/checks/test_host_roundtrip_label_inputs.py` fails when one
starts to (a proxy setting, an apt mirror or non-vendor source, a registry mirror or insecure
registry, a `get_url` or `uri` to a loopback or private literal address, a `callback_plugins`
directory or an `ansible.cfg`), so the table is revisited when it must be.

What reads as the runner's:

- The tool's own Docker commands, before any container exists: the pull and the network create. The
  daemon cannot be reached (`docker daemon`, both); no space left on device (`disk`, pull only);
  a registry rate limit, a 502, 503 or 504, a reset, a timeout, no such host or an EOF
  (`image pull`, pull only).
- `get_url`, rule `get_url answered try-later`: the status code is 429, 502, 503 or 504.
  Kind: `download refused by the server`.
- `apt` and `apt_repository`, rule `apt mirror not serving`: 502, 503 or 504 from the mirror, or its
  "sync in progress" notice. Kind: `package mirror`.
- The `community.docker` image, container and compose modules, rule
  `docker module told to wait by the registry`: `toomanyrequests`, "pull rate limit", 429, or an
  HTTP 502, 503 or 504 status, in the message or stderr. Kind: `registry reply`.
- `command` and `shell`, rule `role's own docker pull told to wait by the registry`: the same
  words, read from stderr only. Kind: `registry reply`.

The pull and the network create are read before any playbook has run, from the image the tool's own
checkout pins, so nothing the pair does can make them. For a task of a playbook, each row needs the
module named (read from the task by `roundtrip_failures.py`, a notification callback loaded from the
tool's own checkout through `ANSIBLE_CALLBACK_PLUGINS`) and the text in the named field. A
`callback_plugins` directory beside the tree's playbook is searched first and can shadow the
callback: one that records nothing reads as the playbook's, one that writes a record of its own can
make a failure read as the runner's. That is no boundary (the tree's code runs on the runner
anyway), so a repository check keeps such a directory, and an `ansible.cfg`, out of `ansible/`.
Left out on purpose, and so the playbook's:
`uri`, `wait_for`, `fail`, `assert` and `debug` (they speak for the role: a service that refuses
a connection is the role's defect); connection refused, a timeout and a failure of name resolution
in a task (a role that manages the resolver, a proxy, the apt sources or a route causes each); 404,
401, 403 and 500; "manifest unknown", "denied", "unauthorized" and "not found" from a pull (a wrong
name, tag or login is the role's mistake); and no space left on device in an apply (the role's own
writes land on the same disk, so a full disk is only the runner's when the floor says so before
the step, and the samples after a failed step show which). A task with `no_log` leaves no text to
read, so it is the playbook's.

A failed apply is read as the runner's only if all of these hold: the run's recap was read, no host
was unreachable and no failure was rescued (a rescued failure's record could hide that the fatal
one left none), there is exactly one record for each failed task, and every one satisfies a row; a
loop needs every failed item to. One task the table does not know makes the whole apply the
playbook's. The failure file lives in the run's work directory with the logs of the run, is never
copied to `--out` and is deleted with the directory.

A role that runs `docker pull` itself and fails is therefore read by its stderr: the registry's
rate-limit or gateway reply reads as the runner's (the registry is speaking, whatever asked it), and
every other thing a pull can print is the role's. `command` and `shell` match by what they print,
not by who spoke: a task that only echoes a rule's text to stderr reads the same (`fail`, `assert`
and `debug` with that text do not, and `2>&1` leaves stderr empty). That is harmless today because
the class is a label on a red result and changes nothing, and no role or role-delivered program
prints those words; it would matter only to a reader that trusted the class, which is why the rule
above forbids that. A role that makes so many pulls that it causes the rate limit itself is a red
night either way.

The image pull is skipped when the pinned digest is already on the machine (`docker image inspect`
finds it), so a re-run with no network, on a laptop for example, starts as it did before the guard.
The result then says `image pull: skipped, the pinned digest is already on this machine (N MiB)`,
and `image_pull` in the file has `was_present: true` and `seconds: 0`.

The failure file is removed before each playbook run and again when it has been read, and only that
file: a regular file (not a link) named `failures-NN.jsonl`, directly in the run's own work
directory. The removal runs on a normal end and on an exception, not on a kill: a run that is
killed with SIGKILL leaves its whole work directory, the failure file included (up to 600
characters of each failed task's message), until the machine is cleaned. On a hosted runner the
machine is discarded with the job.

### What is captured

State is captured by `host_roundtrip_probe.py`, run inside the container, behind one function
(`capture`, which also checks the state complete). It records systemd units with their enabled
and active states, packages, users and groups, and the type, mode, owner, size and sha256 of
every path on the whole filesystem, minus the listed trees (each with its reason in the probe, and
printed in every result). No time is recorded.

- Left out (the directory's own entry is kept): `/proc`, `/sys`, `/dev`, `/run`, `/tmp`,
  `/var/tmp`, `/var/cache`, `/var/backups`, `/var/lib/apt/lists`, `/var/lib/systemd/timers`,
  `/var/log/journal`, and the controller's scratch under `/root` (`.ansible`, `.cache`,
  `.local/state/gh`). Nothing is read under a directory named `__pycache__`.
- Names, modes and owners but not content: `/var/lib/systemd`, `/var/lib/logrotate`, the one file
  `/var/lib/fail2ban/fail2ban.sqlite3` (the ban database the fail2ban daemon rewrites as it runs, so
  its bytes differ between two containers that ran for different lengths; a leftover that deleted or
  re-owned it would still show, and the rest of `/var/lib/fail2ban` is read in full), and what a
  scenario lists under `names_only_trees` (micros1: `/var/lib/branchleft/backup-worker-exporter`,
  whose metric files carry the time of their run).
- Directories only: `/var/log` (log files are written by time; a role's log directory, with its
  mode and owner, is compared).

#### The Docker layer

The probe also asks the Docker daemon in the container what it holds, and the result compares it
like any other state. Each object is one name in the state: `container:NAME`, `image:TAG` (or
`image:ID` for an untagged image), `volume:NAME`, `network:NAME`, `compose:PROJECT`, and one marker,
`docker:layer`, that is `absent` or `present` and is always there: a capture without it never looked
at Docker and is `not proven`.

- container: its name, image reference and image id, state, health, restart policy, the compose
  project and service labels, and one `config` hash of its command, entrypoint, environment, user,
  working directory, mounts, exposed and published ports, network mode, privilege and capabilities.
  A volume Docker named itself, in a mount or a bind, counts as `anonymous`, and a network mode
  `container:X` counts as the name or group key of the container it joins. X is a full id, an exact
  name, or the first 12 or more hexadecimal digits of one id (never of a name); anything else, a
  prefix of more than one id, or a container that is not listed is `not proven`.
- image: each tag, the image id and the repository digests.
- volume: its name, driver, compose project, the names of all its labels (`labels`) and one hash of
  their values (`label_hash`; a label's value is never kept or printed), a `config` hash of its
  driver and options, and a fingerprint of everything under it: every path with type, mode, owner and size, and the sha256 of
  every regular file, streamed. A volume Docker named itself is `volume:anonymous#N`: the daemon's
  label `com.docker.volume.anonymous` says so, and only a record with no labels (an older daemon)
  is told by a name of 64 hexadecimal digits, so a compose volume with such a name is a named
  volume. It is numbered in the order of where it is mounted (the image, destination and name of
  each container that mounts it, or the group key of a generated name; those nothing mounts last),
  its options and its files, with a
  `mounted` hash: equal hosts with other random names pair up, and an extra or a changed one is
  named.
- network: its name, driver, scope, internal flag, compose project and a `config` hash of its
  address ranges, options, flags and what is attached, each container by its name or, for one
  Docker named itself, its group key (the three defaults are compared like any other).
- compose project: each project a `com.docker.compose.project` label names on a container, volume
  or network, with its services and the number of each. A project whose containers went but whose
  volume or network stayed is still named.

A leftover or a difference makes the result `leftover`, and the result names the object and, for a
difference, the fields that differ (`state`, `image-id`, `listing`, `config`); it never prints a
value. `host_roundtrip.py` prints `left behind: container:NAME = (value withheld)`. What is printed
is names: the key of an object is its name, and a name can carry a reference (`image:TAG`, the
`image=REF` in the key of a generated-name group) or a project, volume or network name. The values
(labels, commands, environment, mounts, ports, digests) are hashed or withheld. A `config` hash is
only compared and is never printed. An object the newer release adds and the return does not remove
is a leftover: there is no allowance for an additive one, an extra image included.

When it is read:

- Docker is expected when the container has a Docker client, or when the scenario says
  `docker_expected`. Where it is expected, the daemon must answer every question: a daemon that does
  not answer within 30 seconds, a command that fails, a listing that does not parse, an inspect that
  returns fewer records than objects listed, a record without a field every daemon prints (a
  container's `Image`, `Config.Image`, `State.Status` and restart policy; a network's `Driver`,
  `Scope` and `Internal`; a volume's `Driver`), or no network at all (every daemon has three) makes
  the capture `not proven`. It is never read as a host with no Docker.
- A scenario whose Docker client is a stand-in says so with `docker_stand_in`. Only `micros1`
  carries it (its prepare play puts a client that does nothing at `/usr/bin/docker` beside a
  placeholder unit), and a test fails when any other shipped scenario does. Under it the probe
  refuses (`not proven`) when `docker info` prints a server version or hangs, when `/run/docker.sock`
  or `/var/run/docker.sock` exists, when a `dockerd`, `containerd` or `containerd-shim` process
  runs, or when `/var/lib/docker` holds anything. A client that fails or prints nothing is not
  enough to read `absent`. Otherwise the layer reads `absent`.
- A container with a health check that is still `starting`, or one that is `restarting`, is waited
  for up to two minutes, then `not proven` naming it.
- Where there is no Docker client and the scenario does not expect Docker, or the scenario says
  its client is a stand-in, the layer is `absent` on both sides, printed as `absent on both sides`,
  and is not an error. A capture that reads `absent` while holding Docker names, or reads `present`
  with no network, a scenario that expects Docker and reads `absent`, or one that says there is no
  daemon and reads `present`, is `not proven`.
- A container is read as one Docker named itself only when all three hold: its name has the shape
  Docker gives (two lower-case words joined by `_`), it has no compose project, and no applied role
  gives a container that name. The harness reads the names the applied roles of both commits give
  (a literal `--name X` or `container_name: X`, in every file of an applied role, symlinks followed and each directory read once, and of the
  patterns, and in the scenario's prepare play; not documentation, tests or Molecule). When any
  role names a container in a way it cannot read (a variable, an argument list, the
  `docker_container` module, a file over two megabytes), no name is taken as generated and every
  container is compared by name. A generated one is compared as a group by image reference and a
  fingerprint of its entrypoint and command, with a count, the states and a `config` hash: two runs
  of one thing under two generated names are equal, one more of them is a difference.
- A name used twice (two networks of one name) keeps both, the second as `NAME#2`.
- A volume holding more than 50,000 entries or 256 MiB of files is `not proven`, never read by size
  alone. A volume whose driver is not `local` is named and its contents are not read.

Limits, stated because a clean read does not cover them:

- The `config` hashes are new and have met no real daemon: a field a daemon rewrites between two
  runs would show as `config` on two equal hosts (a red, never a false clean), and the first runs
  with a daemon say which fields are noisy.
- Known sources of a red on two equal hosts, left as they are because a clean read of them would
  hide a change: a compose network whose subnet Docker assigns (it follows the order networks were
  created in), and an environment value a role templates per run (a timestamp, a generated token).
  Each reads as `config`, never as clean.
- What a container does is not compared: its processes, logs and addresses, or the layers of an
  image. Plugins, the build cache and swarm objects (services, secrets, configs, nodes) are not
  captured as objects; where the file walk reads `/var/lib/docker` the files show, and where a
  scenario excludes that tree they do not.
- The generated-name rule cannot see a name a role builds at run time, so such a role turns the
  grouping off for the run; it never hides a name a role writes literally.
- The file walk still reads `/var/lib/docker` as files where the container has a daemon, with the
  noise that brings; a scenario lists what it excludes there. The layer is read by object, so
  excluding that tree does not hide an object.
- A daemon that runs only after the capture, a container that is not yet created, and anything
  another host's daemon holds are not seen. The layer is the daemon in the container the playbook
  was applied to.

Per-container throwaways in what remains are removed by `DEFAULT_EXCLUDES` plus the scenario's
`excludes`. A rule is an exact path or one path segment with a wildcard: `*` stays inside one
segment (`file:/etc/*-` does not hide `/etc/sudoers.d/x-`) and `**` crosses directories only where
a scenario writes it. `test_host_roundtrip` holds a list of paths a role could plausibly write
(sudoers and cron drop-ins, apt sources and keyrings, root's and a user's `.ssh`, systemd units,
`/usr/local`, `/opt/branchleft`, the role data directories, the CA directory, `/srv`, and the
names Docker writes) and requires that no default rule and no excluded tree hides one of them;
widening any rule or tree over any of the listed roots turns it red. The list is a sample of
places, not every path a role will ever write, so a new place is covered by being outside every
excluded tree, not by being on the list.

What a container cannot prove, printed with every result: firewall rules as the host's kernel
holds them (the container only has its own network namespace), kernel settings, mounts and disks,
what a Docker object does (names, references, states, a `config` hash and a volume's files are
compared, not behaviour), the content of data in databases, and a package install against a mirror
that has changed since.

Runs with this version, each a playbook applied in containers on an arm64 Mac (the playbook of
`micros1`, which has no delivered host), one at a time, with `ansible-core` 2.21 and the pinned
image. The pair `2fee7ad1` -> `969a0d53` (the newer commit changes `pull_trigger`):

| Run                                       | Older -> newer                                    | Result                   | Differences                                                                                                                                                | Wall time |
| ----------------------------------------- | ------------------------------------------------- | ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| the real pair                             | `2fee7ad1` -> `969a0d53`                          | `clean`, 4 of 4 captures | none                                                                                                                                                       | 423 s     |
| a drop-in planted by a local commit       | `2fee7ad1` -> a never-pushed commit on `969a0d53` | `leftover`               | `left behind: file:/etc/systemd/system/node_exporter.service.d` (a directory) and `file:/etc/systemd/system/node_exporter.service.d/10-planted.conf`       | 510 s     |
| a new unit, enabled, planted the same way | `2fee7ad1` -> a never-pushed commit on `969a0d53` | `leftover`               | `left behind: unit:planted-leftover.service` (`enabled-state=enabled`), its file under `/etc/systemd/system`, and its link under `multi-user.target.wants` | 519 s     |

The planted commits add two tasks to the `node_exporter` role (a drop-in file in a new directory;
a unit file and its enable) and were never pushed, so those two pairs cannot be re-run from the
repository; the real pair can. The same pair read `leftover` before the capture was made equal:
the one run at the earlier head named six differences, all noise (`fail2ban.sqlite3`, four
first-boot units and `sshd-unix-local.socket`), and the three above have none of them.

The planted unit is a unit the capture must not be blind to: no rule in the harness names a unit,
so a unit left enabled is named. The only rules added for the noise are the one file under "Names,
modes and owners but not content" above and the two equal-boot changes in the per-run paragraph.
What is still not equal and is not hidden: nothing was seen in these runs, but a daemon whose
state a role leaves different between two containers that ran for different lengths of time would
still show, and so would a boot-time unit one side has run and the other has not.

The runs recorded with the first version of the harness predate the whole-filesystem capture and
the shared snapshot and are to be run again.

### Canaries: would the comparison have seen a leftover?

A `clean` is worth something only if the comparison could have seen a leftover. So in every real
run, after the real verdict and its differences are made (the control included) and before the
control's container is removed, the tool plants one known canary for each boundary the comparison
claims to read, captures the container again and compares it with the capture before, with the same
function and the same exclusion rules as the real comparison. Every canary must be named; one that
is not makes the result `not proven: blind to BOUNDARY: NAME was planted and not named`, and the
result and `result.json` say how many were planted and how many were seen
(`canaries planted: N, seen: M`, and a `canaries` object).

A second step changes what the first planted, and the comparison must name the property that
changed. One that is not named makes the result `not proven: blind to change of PROPERTY`.

- A file in a compared tree: `/etc/hostrt-canary-file`. A directory: `/opt/hostrt-canary-dir`.
- A directory named like one the capture prunes (`__pycache__`):
  `/opt/hostrt-canary-dirname-N/__pycache__`, which must keep its own entry.
- Beside each exclusion rule, the default ones and the scenario's: in the rule's directory, the
  nearest names a rule written wider would swallow, each one the rule does not match: for an exact
  rule its name plus `.hostrt-canary`, its name with one character added, and a sibling that shares
  all but its last character; for a wildcard rule the same, made from its fixed start cut by one
  character, so that they fall just outside it.
- Beside each excluded tree: a directory named like the tree plus `-hostrt-canary`, one named like
  it with one character added, one with a suffix after a dot, and a sibling that shares all but its
  last character, each with one entry in it, so a walk that drops whatever starts with the tree's
  name is seen.
- In each names-only tree: a new file. A names-only tree that is itself one file has its mode
  flipped, because a name cannot be added to it. In each directories-only tree (`/var/log`): a new
  directory.
- A systemd unit (`hostrt-canary.service`) and an armed timer (`hostrt-canary-armed.timer`),
  started, so the quiet capture stops it and records it.
- An account and a group, `hostrt-canary`, made with `useradd` and `groupadd`.
- A package, `hostrt-canary`, built with `dpkg-deb` and installed with `dpkg`; nothing is
  downloaded.
- Where a Docker layer is read: an imported one-file image `hostrt-canary:canary` (nothing is
  pulled); a container made from it, in a compose project; a container with a name Docker would
  generate (`hostrt_canary`), compared as a group by image and command, or by name when a role
  names containers in a way the tool does not read; a volume and a network, each
  `hostrt-canary`. The file in the volume is written in a second pass, and the volume must then
  read as changed in its `listing` field.

The changes, each made to a canary of the first step and each required to be named in the field
that differs:

- A file's content at the same size (`content`), its mode (`mode`) and its owner (`owner`), each on
  a file of its own in `/etc`.
- A package, rebuilt at a higher version (`version`).
- A unit's enabled state (`enabled-state`) and the active state of a service that is not a timer
  (`active`).
- Where a Docker layer is read, each object made again under its name, as Docker cannot edit it: a
  container's environment and, on another container, its command (`config`); an image imported
  again under the same tag (`id`); a network's option and, on another, its internal flag
  (`config`, `internal`); a volume's compose project label (`project`) and, on another volume,
  a label that is not the compose project's (`label_hash`). A network's driver is not changed,
  since another driver needs a parent interface of the host.

How the real comparison is kept as it is. The canary pass runs after the real verdict is complete:
the older, the newer and the older again are captured and the control is captured, the differences
are made and the Docker layer is described, and only then are the canaries planted, in the control
container, which nothing waits for. They never exist in the container that was returned, and the
control container is removed (with the volumes of its Docker daemon) as soon as the pass ends, so a
canary cannot be in the real comparison and cannot be a reported leftover. Whatever goes wrong in
the pass, of any kind, is recorded as a canary failure, and the real result is kept: a `leftover` the
real comparison named stays a `leftover` with its differences printed, and the canary reason is said
beside it (`not proven (canaries): ...`; in `result.json` only under `canaries.reason`, the
top-level `reason` of a leftover is empty).

The real result does not wait for the pass. When the real comparison is complete and before the
first canary is planted, the text prints `real comparison: clean|leftover|not proven` with each
difference (no `result:` line, which is the final one's) and `result.json` is written, with
`canaries.pending` true: a clean one reads `not proven: canary pass: not finished` there, a
leftover reads `leftover`. When the pass ends both are said again, and a real clean may only become
`not proven`; a real leftover never changes its verdict or exit code. The whole pass (every plant,
capture and wait in it) has `CANARY_PASS_SECONDS` (600), after which it is a canary failure like
any other (`canary pass: ran past its deadline of 600s`), so a hung daemon in it costs no more than
that and a job cancelled in it has lost nothing. A `clean` becomes `not proven` by design when a canary is
not named, the pass cannot be done (a planting error, a capture error, a bug), a canary name is
already in the capture, or a scenario rule has no neighbour that can be told from it; when the
result is already `not proven` for another reason, the canary reason is said as well. The planting
runs inside the container
(`host_roundtrip_plant.py`, standard library only, fed on stdin like the probe), and never
overwrites what exists. A scenario cannot exclude a canary: a rule that hides one makes that
boundary blind. A rule of a kind other than `file:` (a unit, a package) has no neighbour that can
be planted, so a scenario that adds one is `not proven` until the kind is given one.

Where a Docker layer is not read (a host with no daemon, or a stand-in client) no Docker canary is
planted and the result says so (`canary note:`). A neighbour that falls inside another excluded
tree is left out and the result says which.

What a canary does not prove: that no leftover hides in a tree whose canary was named (a canary is
one name in a tree, not every name), and that what a Docker object does is read (only its name,
reference and fingerprint are). Nor does it show that a rule is not written too wide. A neighbour
is made from the rule as written, so a canary shows that the walk and the comparison honour the
rule, and that none of the nearest names beside it is swallowed; a rule that hides more than was
meant is read by no canary, and review of the rule list remains the control for anything wider.

### Nightly and on demand: `.github/workflows/host-roundtrip.yml`

The workflow runs the tool on GitHub-hosted x86-64 runners (`ubuntu-24.04`, the image the other
Ansible workflows hold; see "The CI runner image pin" in `ansible/README.md`) at 16:27 UTC each day
and on `workflow_dispatch`. It has no `pull_request` or `push` trigger, is not a required check and
gates nothing. It has a read-only token, no secret and no environment.

The nightly run covers every scenario. A first job (`host_roundtrip_matrix.py`, standard library
only) lists the `NAME.yml` files under `host_roundtrip_scenarios/` when the run starts, never a
`NAME.prepare.yml`, so a scenario added to the repository is covered the next night with no list to
keep. The round trip is then a matrix of one leg per scenario, each on its own runner with a 45
minute limit and its own job summary; `fail-fast` is off, so one leg's leftover does not hide the
others, and the run is red if any leg is. A dispatch covers every scenario when `host` is empty (the
default, as the schedule does) and the one scenario it names otherwise; a name that is not a
scenario is refused before any leg starts, and there is never a silent single default. `older` and
`newer` name the pair and are run as named (an empty `newer` is the tip, an empty `older` the commit
before the latest change under `ansible/`). With neither given, each leg chooses its own pair, as
below.

#### Which pair a night runs: `host_roundtrip_pick.py`

A pair is two adjacent commits of the first-parent history of the branch the run is on (the older
is the newer's first parent). Each leg reads the newest `SCAN_LIMIT` (60) pairs, newest first, for
its own host, and runs the first that is worth running:

- `empty`: the newer release changes no role the host applies (and nothing it loads): passed over.
  The test is the reach reader the round trip itself uses (`skipped_reach.py`), asked about the
  roles the host applies as well as the roles its scenario skips, in one reading. It is not the
  whole of what the round trip reads: first, a pre-filter (`git diff -- ansible`) drops at once, as
  `empty`, any pair that changes no path under `ansible/`. The reach reader also credits a role
  with a file outside `ansible/` that the role names (the `deploy_verifier` role names this
  workflow file), so a pair that changes only such a file is `empty` here though the round trip
  would see a change. The pick can therefore under-count the pairs that change a host, and never
  runs a pair the harness would refuse for what the pre-filter dropped.
- `refused`: the pair changes a role the scenario skips, or cannot be read, so the round trip would
  end `not proven` before a container starts: passed over.
- `too old`: the host playbook is missing at either commit, a role the scenario skips is in
  neither playbook, or the older commit is before the commit that added the scenario file: passed
  over.
- `beyond`: the newer commit landed before the tip the oldest run read ran on, so an earlier night
  may have tested it and the record of that is gone: passed over (see the limit below).
- `tested`: an earlier night gave a verdict on this pair (below): passed over, for at most
  `CANDIDATE_LIMIT` (5) pairs that would have run. If all of those are tested, or none exists in 60
  pairs, the leg has no pair: it says so in its summary, starts no container, writes the standing
  `no pair` and proves nothing (a notice "Nothing proven tonight"; the leg is green).
- `tried`: a leg picked this pair and gave no verdict (below) twice: passed over.

Successive nights therefore cover different releases. A pair that finished with any verdict about
the host (clean, changed nothing, or left something behind) is tested and the schedule never picks
it again: a pair is two fixed commits, so another run could only say the same. The night that finds
a leftover goes red, and that is the finding. A leg that gave no verdict (an infrastructure failure,
a scenario or harness fault, not proven) is not tested: its pair is picked again, and after two
such tries in the records read it is passed over, so it cannot block the host.

How an earlier night's pair is known: the pick step prints a notice (title `Round trip pair
picked`, message `older=ID newer=ID`), and a leg that returned clean, or whose pair changed
nothing, prints another (title `Round trip pair tested`, message `standing=... older=ID newer=ID`;
a leg that found a leftover prints one with `standing=leftover`). GitHub keeps both on the job. The
next night's leg lists the last 10 completed scheduled runs of this workflow, reads its own host's
legs (green or red) and their notices through the run's own read-only token. These are public run
records, so no permission, secret or action is added; the one use of `github.token` is that step's
environment, and a pin test holds it there. Artifacts are not used: downloading one needs the
`actions: read` permission. A date-derived rotation was not used either: it would repeat or miss
releases as commits land. If the records cannot be read the leg runs the newest pair and its
record says `not read`, so a repeat is visible rather than silent.

The limit of the records: a verdict is forgotten when its run is more than 10 runs old. A pair
whose newer commit is not after the tip the oldest of those 10 runs ran on could have been tested
before then, so it is passed over (`beyond`) rather than picked as if new. Every pair weighed
therefore landed since then, and no run before then could have picked it. The cost is that on a
quiet stretch the legs say "Nothing proven tonight" rather than reach back to older releases. At
the pace of the last 30 days (24 first-parent commits a day on average; 120 in the quietest 10
days) the 60 pairs scanned span about two and a half days, so the horizon seldom binds; it is what
keeps this true on a quiet week.

Coverage is said per host, because one pair is tested a night and most are not. The pick step's
summary and the last job each print, for every host, how many pairs that change it were seen since
last night's run (the pairs after the tip of the newest completed scheduled run; when that tip is not
among the 60 pairs scanned, the newest 60 are counted and the line says so) and how many of those
are not tested, counting the pair run tonight as tested. On ops1 at the time of writing, 57 of the
newest 240 pairs change the host, about 5.7 a day against one test a night, so about four in five are
never tested; nothing here changes that, it is now stated each night.

A cancelled leg is never read as a verdict, but a leg that printed the `picked` notice and ended
`cancelled` (a pair that hangs until `timeout-minutes` ends so) counts as one try, so a hanging
pair is passed over after two nights. Only completed scheduled runs of this workflow on `main` are
read: the query asks for them, and each run listed is checked for its event, status, branch and
workflow path again. A reply cut short or malformed is treated as unreadable history: the leg runs
the newest pair and its record says `not read`. The link on a leftover line must be a run of this
repository, or the record is not read.

For every leftover notice in the runs it reads, a leg records the host, pair and run, and the last
job prints one line for each: `left something behind; not re-run, the commits are fixed`. That line
alone does not make the run red.

The last job prints, for each host, the pair that ran and why: how many newer pairs were passed
over and why, and whether the history was read. A host is named there by its scenario file's name,
which is in this repository; no value is printed.

Every run is its own concurrency group (`github.workflow` and the run id), and nothing is
cancelled. A group shared by runs would let a newer pending run replace an older pending one,
silently dropping the nightly run (shown as cancelled, not red) when dispatches queue, and a group
shared by the legs would do the same to a leg. Each leg is a separate hosted runner, so no two
share a machine; `scripts/test_workflow_concurrency.py` also refuses an expression in a job's group.

The leg fails when the tool exits non-zero: a leftover, `not proven`, or a refusal. The tool step
always writes `result.json` first, and the last step prints the leg's job summary from it with
`host_roundtrip_summary.py`: the verdict, the pair of commits, the Docker layer (counts only), the
canaries planted and seen, and each name left behind as a path, a unit, a package, an account or a
Docker container, image, volume, network or compose project, in plain words. It never prints a
value (a Docker object is named, never described), a host name or an address, because the
repository is public. The full tool output is in the job log. A line of a kind it does not know is
listed as unreadable under a red alert and never dropped. A verdict it does not know, or a clean
verdict that lists a difference or a canary not seen, prints "result not understood", never
"matched", and the summary step exits non-zero, as it does for a missing or unreadable result file.
No leg's summary says the host matched the control: a clean return says it left no difference in
what the capture reads, and a result describes a playbook in containers, not a machine.
Every leg's summary names the pair it ran (the older and newer commit, short ids, taken from the
result or else from the pair the workflow chose, so a leg that stopped before it wrote a result
still names it) and has one line, "Proved that night", saying what the leg proved: no difference
from the control, a leftover, or nothing. The canary reason (`canaries.reason`) is shown whenever
there is one, beside a `leftover` as well as under `not proven`.

A leg that proved nothing is visible outside its summary text. A pair whose newer release changed
nothing on the host leaves the leg green, with a notice annotation ("Nothing proven tonight"), and
the heading of its summary says nothing was proven tonight; so does the heading of a leg that is
not proven, left no result or left one the summary did not understand (those legs are red). Each
leg keeps a one-line proof file, and the last job (`tally`) says "N of M legs proved something",
where M is the number of legs the matrix started. A leg proves something only if it returned clean
or found a leftover. A night where no leg proved anything is green when no leg is red and says so
in one prominent line; it never names a leg, and it never decides whether the run is red.

The summary reads `result.json` schema 2. A `failure_class` other than `none` is shown with its
kind (`infrastructure` has one of: disk, image pull, Docker daemon, download refused by the
server, package mirror, registry reply) in plain words, with the rule beside it: the class is a
label for whoever decides what to do about it, the run is red, and nothing is excused. A class or
kind the summary does not know is shown as the tool wrote it, never dropped, and a field it does
not know is ignored. A `not proven` shows every line of the reason as the tool printed it, the
runner's lowest free disk beside its floor, and how long the image pull took.

The tool itself prints no values; hiding in the summary is a second lock, because the repository is
public. It hides IPv4 and IPv6 addresses (any textual form: compressed, bracketed with a port, with
a zone), long encoded values (a run of 32 or more letters and digits that is mixed case or hex; a
`/` ends a run, so a path stays readable) and the scenario's name (as a whole word, so
`/opt/app1/bin/app1-run` prints as `/opt/[host]/bin/[host]-run` and `myapp1` is left alone). It does
not hide a host name other than the scenario's, a short key, a MAC address, a time or a `::` in a
C++ or Ansible name; an eight-group string of hex pairs reads as an IPv6 address and is hidden.

`workflow_dispatch` appears in the Actions tab only once the file is on the default branch, so the
workflow cannot be run from a branch before it merges.

### Which playbook first, and what blocks the others

`micros1` is first, and it is a playbook with no delivered host behind it today (it is not an
enrolled host; the other playbooks in the table below are read, not run): ten roles, none of them takes `host_inputs` (no private inputs to invent), none
needs the Docker daemon (`storage_gateway` holds its unit off until the owner places its files),
and its one firewall role loads its rule into the container's own namespace. Run, not read: it
converges and a second apply changes at most one task. The table for the other nine is read from
the playbooks and role tasks and has not been run.

Every host also carries `ansible_runtime`, `pull_trigger`, `host_look`, `deploy_verifier` and
`node_exporter`, which converge here (they download from the package mirrors, PyPI and GitHub
releases), and `host_baseline`, which needs the Docker packages and unit stood in (see
`micros1.prepare.yml`). Seven hosts also carry `egress_nat`, which sets `ip_forward` with sysctl
and cannot run: it is a skipped, listed role.

| Host  | Roles that would block it, and why                                                                                                                                                                                                                                                                                                    |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| dbt1  | `host_inputs` (a seeded root-only inputs file with the tenant entry key and an address: values to invent), `egress_nat`, `db_t1` (starts a database image through the deploy program: Docker daemon, data directory, DOCKER-USER rules), `db_t1_tenant_entry` (stand-in play of 149 lines for its own test)                           |
| appt1 | `host_inputs`, `seed_host_inputs_tool`, `egress_nat`, `tenant_onboarding` (volume program drives Docker), `tenant_entry` (node runtime download, secrets program), `deploy_tooling` as class app (loads DOCKER-USER chains that Docker itself makes)                                                                                  |
| edget | `host_inputs`, `egress_nat`, `ci_jump` (sshd and account arrangements; the role's own stand-in play is 283 lines), `edge_stack` (compose project and CrowdSec; may be held by the owner switch, which would let it run), `tenant_scrape_tunnel`, `deploy_tooling` class app                                                           |
| app1  | `host_inputs` (needs at least one deploy slot and SMTP values), `breakglass_grant_host` (pulls an image by digest: Docker daemon), `website_app1` and `publicpress_website_app1` (compose files; with no image they deploy nothing, so likely run), `deploy_tooling` class app, `tenant_onboarding`, `promote_host`, `export_bundler` |
| mx1   | `host_inputs` (optional there), `mx1_stack` (apt resolver and unbound on port 53, resolvconf mask, Stalwart compose project: Docker daemon, DNS), `mail_reconcilers` (mints mailbox credentials against a running Stalwart). An agent never touches mx1                                                                               |
| db1   | `host_inputs`, `egress_nat`, `db1_stack` (MySQL packages from a vendor repository, data directory, compose project), `db1_grants` (needs a running MySQL), `deploy_tooling` class app                                                                                                                                                 |
| demo1 | `host_inputs`, `demo1_build` (compose, router and broker accounts, uid register), `demo1_egress_spool` (DOCKER-USER rules, image carried by file), `broker_deploy`, `spool_path_account`, `node_exporter_public` (client-certificate web config)                                                                                      |
| edge1 | twenty roles: `edge_firewall` (nftables, sysctl, masks `nftables.service`), `egress_nat`, `edge_stack`, `monitoring_stack` and `sweego_receiver` (compose, DOCKER-USER), `ci_jump`, `ntfy_pager`, `host_inputs` and more                                                                                                              |
| ops1  | twenty-seven roles: compose stacks (`control_plane`, `nextcloud_stack`, `status_page`), databases that must be running (`control_plane_db`, `backup_worker`, `backup_restore`), `spool_paths` (a dummy network interface), `host_inputs`, `egress_nat`                                                                                |

**Fifth batch: the approvals relay's journal (a new check name).**

- `journal-relay` (ops1) is the `journalctl -u provisioning-controller-relay.service -n 200` read, like
  the other journal checks, and prints the usual `journal_relay_*` counts. From the relay's own lines it
  also prints `relay_runs_added`, `relay_approvals_added`, `relay_runs_removed`, `relay_approvals_removed`,
  `relay_runs_unchanged` and `relay_runs_refused` (as `controller-pass` does; the removed pair counts runs
  that removed at least one approval the source no longer lists, and the approvals removed), and
  `relay_runs_departures_left_out` and `relay_departures_left_out`, the
  count of `relay: N departure(s) left out of the ledger` lines and their total. Counts only: no approval,
  slug or address is read out.

## edge_limit_sender.py: the capped limit test sender

Sends plain GET requests at a capped rate to one named target, and prints one summary line: counts by status, requests sent, timeouts, dropped connections, median and slowest times, and why it stopped. The output holds no address, no header and no body; a refusal prints a fixed reason, never the value it refused. The caps are constants in the module: 16 requests a second at peak, 4 requests open at once, and 600 seconds in all (a 480-second ramp, then a 120-second hold), which makes 9600 requests at most. The targets are a closed table in the module, and the command takes only a name. Extra words on the command line are refused without being echoed. It refuses while the table holds the placeholder, and it refuses an address whose host is not printable ASCII without spaces, has labels longer than 63 characters or a host longer than 253, or whose path is not printable ASCII.

Name lookup: the name is looked up once, before the first request, under its own deadline of 10 seconds. A failed lookup, or one past that deadline, refuses the run before anything is sent. Every request then connects to that first address; the name stays the TLS server name, the certificate's name and the Host header, so the certificate is still checked against the name. The lookup runs on a daemon thread, so a lookup that never returns cannot keep the process open.

Deadline: each request has one deadline of 10 seconds, from its connect to the last byte read. A request not finished by then is a timeout, and its socket is cut at once, including during the TLS handshake, so a slow trickle cannot outlive it. Requests run on daemon threads, so a request that never returns cannot keep the process open either.

Stopping: the run stops once five bad answers in a row have been recorded, counted in the order the requests were sent. A bad answer is a 5xx, a timeout, or a dropped or refused connection; any other answer, a 429 included, starts the count again. The stop reason is `cut-off` when a 429 was seen earlier and the bad run holds no 5xx (the limit looks like it is blocking us; the edge's own counts say whether it was), and `distress` otherwise. The stop is latched when it is reached and nothing later clears it. After a stop, the requests still open get at most one deadline; one still running then is counted as a timeout. The run sends for 600 seconds in all, and the summary comes at most one deadline after sending stops.

One run at a time: the workflow's concurrency group holds that, and it is not checked here. Two runs together would double every cap.

Tests: `test_edge_limit_sender.py`, which run on a local HTTPS server on 127.0.0.1, a trickling server for the deadline, scripted answers, a stubbed slow lookup, a stuck worker in a child process, and odd host names, with an injected clock. No test contacts a real host.

## publish_host_secrets.py: publishing the host secrets

Checks every host through the release chain, then writes three environment secrets. Nothing is
written unless every host passes.

Run with `python3 -I`, from any folder:

    python3 -I publish_host_secrets.py --addresses FILE --login USER --via USER

- One address source is required. `--addresses FILE` is any saved known-hosts file, one
  `address ssh-ed25519 KEY` line per host. A host's address is the one whose line holds its key in
  the committed `look_known_hosts` (the plan checks each key against its host). Other lines are
  ignored, hashed lines included. A host with no such address, or with two, is refused.
- `--facts FACTS.json` is the other source: each host's name, address and host key. A key that
  differs from the committed line is refused.
- The addresses checked are the addresses written; nothing is read from the operator's ssh config.
  A refusal at this stage comes before any check or write, and names only hosts.
- `--login` is the pipeline account on each host. `--via` is the operator's own login on the
  two hops: edge1 first, then edget for the hosts behind it. The operator's keys for the hops
  must be in ssh-agent (run `ssh-add` first). The checked host is offered no key at all.
- The write order is `SSH_KNOWN_HOSTS` (ansible-plan, ansible-hosts, control-plane-step), then
  `SSH_HOSTS` (ansible-plan, ansible-hosts), then `SSH_JUMP2_HOSTS` (ansible-plan,
  ansible-hosts). `SSH_JUMP2_HOSTS` holds the release hosts behind edget: appt1 and dbt1.
- A facts file must name exactly the release hosts: app1, appt1, db1, dbt1, demo1, edge1, edget and
  ops1. A missing host or an extra one (micros1 is not a release host and has no host key) is
  refused before any check.
- Each check runs `ssh -F <config> target true` with a config written 0600 into a folder made
  for the run and removed when it ends. A check passes only when the host key was accepted and
  the login line is the checked host's own. A refused or changed key, an unreachable host, and a
  hop that refuses the `--via` login all fail, and a hop that refuses shows as NOT verified.
- Every value reaches `gh` on standard input, never on its command line. Nothing is printed but
  host names and secret names.
- `--first-key NAME=ADDRESS` (with `--addresses` only) adds one host that has no committed key yet.
  NAME must be in `NOT_YET_ENROLLED` (today only `micros1`), and ADDRESS must be the address
  that shows exactly one ssh-ed25519 key in the saved file, which becomes the host's key. Refused:
  no such line, two keys at the address, a key that is another host's committed key, an address
  that is another host's, or a name that already has a committed key. The host is checked live
  through both hops like the others, and is then in all three lists, behind the second hop (so in
  `SSH_JUMP2_HOSTS` too). After a successful write the tool prints one line,
  `micros1 ssh-ed25519 KEY  (public: add to ansible/tools/look_known_hosts)`; commit that line
  to `look_known_hosts`, or the look has no committed key for the host.
  Run `publish_host_secrets.py` again without `--first-key` to put the lists back to the eight
  release hosts.

Exit codes: 0 every secret written; 2 the facts, the committed keys or the logins are refused, nothing checked or
written; 3 a host failed its check, nothing written; 4 a write failed, and the secrets written
before it stay as they were set.
