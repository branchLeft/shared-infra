# ci_jump

Owns the two things that decide which private hosts the gated Ansible run may reach through a jump
host: the jump account's root-owned `authorized_keys` file and the sshd drop-in whose `Match User`
block gives the account its settings. Each key line allows port 22 of the named hosts and nothing
else, and sshd's own `PermitOpen` for the account carries the union of the keys' lists, so adding a tenant host is
one reviewed line in the host's `owner_vars` file and a gated run, not a hand edit on the jump
host. The role works on any jump host: `edge1` and `edge-t`, each with its own
`owner_vars/HOST.yml`, its own jump account and its own address. Nothing in the role is specific to
one host. A host may also carry a second account, for the spool tunnels of ops1 (see "The second
account: spool"); only `edget` does, and the role leaves it switched off until the owner turns it on.

## What the role does, and what it does not

- **Report, always, read only, naming no account.** Every run prints which local accounts carry
  forwarding options (`permitopen`, `permitlisten` or `port-forwarding`) in the key files sshd reads
  for them. The files are found per account with `sshd -T -C user=...`, so a `Match` block's
  `AuthorizedKeysFile` is followed. The report names an account by its index in the report and by
  the class of its shell (`nologin`, `false` or `login`), never by its name: the name of the jump
  account is held out of the public Actions log. For each account it prints, per key line, the
  option names, the `permitopen` host and port, the key type and a 12-character fingerprint; whether
  all lines carry the same `permitopen` set; whether the key file is the managed one and root-owned;
  what sshd reports for TCP forwarding, `AuthorizedKeysCommand` and `PermitOpen`; and, for each
  destination, whether it is in the key lines, in sshd's `PermitOpen`, and in the owner's list. It
  never prints a key body, a comment field or the value of any option other than `permitopen` and
  `permitlisten`. With `ci_jump_manage_keys` false the role writes nothing, and on a host where no
  earlier release delivered anything it reports no change, so the gated plan stays clean; what it
  removes on a host where one did is the next bullet. Host names and private addresses are
  printed as destinations; they are already public in this repository (`hetzner/tenants.ts` and
  `hetzner/egress.ts` hold the tenant host names and the private addresses), so the report crosses no
  new boundary.
- **Remove, when the release being applied no longer manages the keys.** What an earlier release of
  this role delivered, and this one does not, is taken away: see "What it removes when a release
  stops managing the keys".
- **Write, only when `ci_jump_manage_keys` is true.** Two files, both `root:root` at `0644`, written
  with `ansible.builtin.template` and never with `authorized_key` into a home (that would hand the
  account the ownership of its own keys):
  - `/etc/ssh/authorized_keys.d/branchleft-jump` becomes exactly one line per declared key: `restrict`,
    `port-forwarding`, one `permitopen="HOST:22"` per declared destination, `command="/usr/sbin/nologin"`,
    then the key type and body, and nothing else (the key's comment is dropped);
  - `/etc/ssh/sshd_config.d/40-branchleft-jump.conf` holds the `Match User` block the private
    jump-host runbook documents (the key file as `AuthorizedKeysFile`, `AuthenticationMethods publickey`,
    `AllowTcpForwarding local`, `PermitOpen` with the union of the keys' destinations on port 22, and every
    other forwarding and tty setting off, `ForceCommand /usr/sbin/nologin`), closed by `Match all`.
    Both are made from the same two variables, `ci_jump_destinations` and `ci_jump_keys`, so the key
    lines' `permitopen` and the block's `PermitOpen` cannot differ; `test_ci_jump_pins.py` proves
    both templates read only those and render what the module expects.
  - **A key may have a list of its own.** An entry `{key, destinations}` makes that key's line
    carry its `destinations` and no other: it reaches those hosts and none that only the shared
    list holds. An entry with no `destinations` takes the shared `ci_jump_destinations`. sshd's
    `PermitOpen` for the account cannot differ per key, so it holds the union of every key's list
    and each key line narrows it to its own; the union adds nothing a key line does not name. A
    key's own list need not hold the jump host's own address (only the shared list must), and an
    empty or null one is refused, never read as the shared list. The plan prints each key's
    wanted and live `permitopen` set by fingerprint.
  - **No path is made from the account's name.** The owner ruled that the account's
    name is not published. A path
    is printed by a lot of tooling, so the two files and the directory are named for the role's
    purpose, and `test_ci_jump_pins.py` and both Molecule scenarios fail on a path that holds the
    name. The drop-in is `40-` so that it sorts ahead of the earlier hand-made `50-` file: while both
    are on the host sshd already applies the new one (the first value sshd obtains wins), and the
    read-back proves that before the old file is removed.
- **Migration from the hand-made layout.** The private runbook lays the files out by hand at
  `/etc/ssh/ACCOUNT/authorized_keys` and `/etc/ssh/sshd_config.d/50-branchleft-ACCOUNT.conf`. Those
  paths are made from the name, so the role builds them at run time from `ci_jump_user`
  (`ci_jump_legacy_*` in `vars/main.yml`), prints none of them (the module is given them and only
  counts them, and every task that handles one hides its result and its diff), and never ships
  them. The order, in `tasks/_write.yml`:
  1. Refuse, before anything is changed, an old path that is a link or the wrong kind of thing.
  2. Keep the old and new files in memory for a rollback, and make the marker (below) when the
     module's plan says a write is owed.
  3. Write the new key file and drop-in, `sshd -t`, reload sshd if either changed, and read back
     (the new files exact, and sshd's own answer for the account).
  4. Only then remove the old drop-in and key file, and the old directory when nothing else is in it.
     Nothing is removed recursively but that directory.
  5. `sshd -t` again, reload again, and read back again, now also requiring the old files gone
     (`E-LEGACY-PRESENT`).
  6. Take the marker away.
     A failure anywhere puts every file back as it was (the new files as they were, the old files and
     their directory byte for byte), checks the whole configuration with those files back, reloads
     sshd when that check passes (the item "Check, reload, read back" says what happens when it does
     not), and fails the run. A second run finds the host finished and changes nothing. A host that
     never had the hand-made layout skips steps 4 and 5.
- **A pull that dies after the write still reloads sshd.** Before the first write the role leaves
  `/run/branchleft-jump-reload-owed` whenever the module's plan says a write is owed (a managed file
  not exactly as wanted, or an old file still there). The next run reloads sshd if the marker is
  there, even though the files by then read as wanted, and takes it away after the last read-back.
  `/run` is cleared at boot and a boot starts sshd afresh. A finished host has no marker and is not
  reloaded. `sshd -T` cannot be used for this: it parses the files on disk, not the running daemon.
- **Check, reload, read back.** After the write the whole sshd configuration is checked with
  `sshd -t`, sshd is reloaded when either file changed, and the module reads both files back and asks
  `sshd -T -C user=ACCOUNT,host=x,addr=OWN_ADDRESS` what sshd applies to the account. A failed check
  or read-back puts the previous files back and checks the whole configuration again. When that check
  passes the rescue reloads sshd, takes the marker away, puts back the previous key file (or removes
  the one the host did not have) and fails the run. When it does not pass (for example a file in
  `sshd_config.d` that the role did not write and that sshd rejects), the rescue reloads nothing,
  leaves the marker so that the next run reloads, leaves the new key file (the running sshd still
  serves from it), and fails the run naming the step. The reload is never ignored: one that fails stops
  the rescue loudly. This is the same shape as the `tunnel_account` replica half, except for that
  condition.
- **Remote forwarding is refused.** A key line with `port-forwarding` also lets its holder open a
  listening port on the jump host (`ssh -R`) unless sshd says `AllowTcpForwarding local` for the
  account. The read-back requires exactly that, and refuses any other value (`E-SSHD-FORWARDING`),
  including one set by a `Match` block that outranks the role's. `molecule/default` makes the
  attempt with the real key against the real sshd and requires it to be refused.
- **Guards, each with its own code, a unit test and a refusal case that must fail** (see
  `molecule/refusals`):
  - destinations: a wildcard (`E-DEST-WILDCARD`), a port (`E-DEST-PORT`), a quote
    (`E-DEST-QUOTE`), a comma (`E-DEST-COMMA`), a space or control character (`E-DEST-SPACE`), an
    IPv6 form (`E-DEST-IPV6`), any other malformed name (`E-DEST-SHAPE`), a repeat
    (`E-DEST-DUPLICATE`), an empty list (`E-DEST-EMPTY`), a non-text entry (`E-DEST-TYPE`);
  - the jump host's own address: unset (`E-OWN-EMPTY`), not an IPv4 address (`E-OWN-SHAPE`), not a
    private one, that is outside 10/8, 172.16/12 and 192.168/16, loopback excepted for a test host
    (`E-OWN-PRIVATE`), or not among the destinations (`E-DEST-OWN`). The runner reaches every host through the jump once the
    jump pair is set, the jump host itself included, so a list without the jump host's own address
    on port 22 fails the plan of every host, and the pull that would correct it is one of those
    plans;
  - keys: an empty list (`E-KEY-EMPTY`), an unknown shape, found by decoding the key blob and
    matching its embedded type, or options in front of the key (`E-KEY-SHAPE`), a repeat
    (`E-KEY-DUPLICATE`), a non-text entry (`E-KEY-TYPE`);
  - account: none named (`E-USER-EMPTY`), a malformed name (`E-USER-SHAPE`), root or an account
    another role owns (`E-USER-FORBIDDEN`), absent (`E-USER-ABSENT`), a shell that can run a command
    (`E-USER-SHELL`: only `nologin` and `false` pass);
  - sshd, before the write: sshd not answering (`E-SSHD-UNAVAILABLE`), forwarding disabled outright
    (`DisableForwarding`, `E-SSHD-FORWARDING`) and an effective `AuthorizedKeysCommand`
    (`E-SSHD-KEYSCOMMAND`), the two things the drop-in cannot put right;
  - sshd and the files, after the write: forwarding other than `local` (`E-SSHD-FORWARDING`), a key
    command, a key file other than the managed one (`E-SSHD-FILE`), a `PermitOpen` that is not the
    owner's list (`E-SSHD-PERMITOPEN`), any other setting of the runbook changed
    (`E-SSHD-EFFECTIVE`), and a file that is not exactly the wanted text, not `root:root` at
    `0644`, or in a directory that is not `root:root` at `0755` (`E-READBACK-MISMATCH`).
    A refusal message is a code and an entry number, never a value.
- **One account has one owning role.** The jump account may not be root, the `ci_login` account or
  the `tunnel_account` account. Two roles writing one account's keys would remove each other's
  keys, so the role refuses rather than share. The same holds for the role's own two accounts: the
  second may not be the first (`E-USER-FORBIDDEN`), and each has its own two files.

It does not create, edit or lock an account, install a package, or manage a key anywhere but the one
file. It writes
no file but the two above, the directory `/etc/ssh/authorized_keys.d` and the marker, and it
removes the old hand-made layout only as the migration above says.

The report reads other accounts' key files as root. It opens each with `O_NOFOLLOW` and `O_NONBLOCK`
and checks the opened descriptor with `fstat` for a regular file, so a link or a pipe put there by a
local account is skipped and cannot make the pull read another file or hang.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the five variables and
[`defaults/main.yml`](defaults/main.yml) holds the defaults of the four others (`ci_jump_user` has none and is optional: see below). Four are read from the host's
file under `ansible/owner_vars/` (`edge1.yml` today). The fifth, `ci_jump_user`, comes from the
host's private inputs file through `host_inputs` and is in no file of this repository.

| Variable               | Default | Meaning                                                                                                              |
| ---------------------- | ------- | -------------------------------------------------------------------------------------------------------------------- |
| `ci_jump_manage_keys`  | `false` | `false`: report only. `true`: guards, write, check, reload, read-back.                                               |
| `ci_jump_user`         | none    | Optional input. The jump account, from `host_inputs`; never committed or printed. Needed only when the flag is true. |
| `ci_jump_own_address`  | `''`    | The jump host's own private IPv4 address; it must be a destination.                                                  |
| `ci_jump_destinations` | `[]`    | Host names or IPv4 addresses, no port. The role adds port 22. The list of every key that has none of its own.        |
| `ci_jump_keys`         | `[]`    | `{key}` or `{key, destinations}` entries: public keys, one per entry. Read only when the flag is on.                 |

The port (22), the fixed options (`restrict,port-forwarding`), the forced command, the paths of the
key file and the drop-in, the name of the sshd service and the accounts other roles own are constants
in [`vars/main.yml`](vars/main.yml), so an inventory cannot change them. The module
(`library/ci_jump_authorized_keys.py`) pins the same values for itself, as the oracle of its
read-back, and `ansible/checks/test_ci_jump_pins.py` holds the two copies equal, holds the account
names equal to `ci_login_user` and `tunnel_account_user` in their own roles, and holds both templates
to the module's text. `ansible/checks/check_enrolment.py` (R10) allows the four variables other than `ci_jump_user` in
the `owner_vars` file of every host in `JUMP_HOSTS`, which must be the hosts whose row in
`ansible/checks/host_roles.yml` lists the role, and refuses an `owner_vars` file that holds
`ci_jump_user`.

The second account's four variables are in the next table. Its name is not a variable: it is the
constant `ci_jump_spool_account` in [`vars/main.yml`](vars/main.yml), `spool-jump`, which the role
makes itself when it is absent. The name is public, unlike the first account's: the account opens one
port on one private host, and no pipeline uses it. `test_ci_jump_pins.py` holds it apart from every
name in `ci_jump_owned_accounts`, so it can never be the pipeline's `ansible-ci`.

| Variable                     | Default | Meaning                                                                                                      |
| ---------------------------- | ------- | ------------------------------------------------------------------------------------------------------------ |
| `ci_jump_spool_manage_keys`  | `false` | `false`: the second account is not looked at. `true`: guards, make account, write, check, reload, read-back. |
| `ci_jump_spool_destinations` | `[]`    | The spool hosts' private IPv4 addresses, no port, written plainly. The role adds the port.                   |
| `ci_jump_spool_port`         | `22`    | The one port every spool destination is opened on: the far host's sshd port.                                 |
| `ci_jump_spool_keys`         | `[]`    | `{key}` entries: public keys, one per entry. Read only when the flag is on.                                  |

A destination must be the exact text the runner's `ssh` sends for the host: sshd matches `permitopen`
and `PermitOpen` literally, so a name in the list and an address on the command line do not match each
other.

### How the account's name reaches the role

The name of the jump account is the owner's secret and is in no file of this repository, no
pull-request text and no log. It reaches the role as the host input `ci_jump_user`: the owner writes
it once into the host's root-only file `/etc/branchleft/host-inputs.json`, the `host_inputs` role
(the first role of the host's playbook) sets it as a fact before this role runs, and this role reads
the one variable `ci_jump_user` as it reads any other. For edge1 the row of
`host_inputs_required_by_host` holds it (a twelfth key) and `host_inputs_optional_by_host` lists
it, so the file may leave it out until the owner has seeded it. It was required in the first
version of this role, and edge1's gated plan then failed as exit 30 (`host_inputs[missing-key]`)
because the tool that seeds it comes only with the commit that adds the role and a failed plan
never reaches the apply that delivers a commit. Without it the role only
reports and prints a `WARNING ci_jump` line in the plan; with the flag true and no name it stops at
`ci_jump[user-missing]` before any task that handles a name. On edge1, once, as root, hidden
prompt, nothing echoed, after the apply that delivers the tool:

```text
python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host edge1 --set ci_jump_user
```

The tool asks for the name hidden and prints the key name and the byte length only. Everything the
role prints or logs is written so that the name is in none of it: the argument spec marks it
`no_log`, the module takes it as a `no_log` parameter, every task that handles it, or a path made
from it, hides its result and its diff, no managed path holds it, and `molecule/default` requires
the name to be absent from the log of every run of the role and from every path under `/etc/ssh`.
The role reads the name only when the flag is true; a run with the flag true and no name stops at
`E-USER-EMPTY` before any write.

Public keys are not secrets, but every task that handles them sets `no_log: true` and `diff: false`
(ANS-16), the module returns fingerprints only, and the plan shows no key. The text the role prints is
also kept out of the plan scan of the gated apply (below).

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`.
- Target: a Debian-family host with OpenSSH (`/usr/sbin/sshd`, run as root for `sshd -T`), the
  drop-in directory `/etc/ssh/sshd_config.d`, systemd with `ssh.service`, and Python 3. The test image
  is Debian 13, the release the production hosts run.
- The jump account already exists, with a shell of `nologin` or `false`. The role never makes it.
  The second account is the exception: the role makes it itself when its own flag is on and it is
  absent (see "The second account: spool").

## What it changes on a host

- With the flag false: nothing is written. Files an earlier release delivered and recorded are
  removed (the next section), and a record of what the role delivered is kept at
  `/var/lib/branchleft/owned_paths/ci_jump.json` and `ci_jump.adopted`, root-only.
- With `ci_jump_spool_manage_keys` true: also `/etc/ssh/authorized_keys.d/branchleft-jump-spool` and
  `/etc/ssh/sshd_config.d/41-branchleft-jump-spool.conf` (`root:root`, `0644`), the marker
  `/run/branchleft-jump-spool-reload-owed` while a reload is owed, and a reload of `ssh.service`
  when either file changed or the marker was left. Nothing of the first account's.
- With the flag true: `/etc/ssh/authorized_keys.d` (`root:root`, `0755`), and, when this run makes
  it, the empty mark file `/etc/ssh/authorized_keys.d/.branchleft-jump-made-this-directory`,
  `/etc/ssh/authorized_keys.d/branchleft-jump` and `/etc/ssh/sshd_config.d/40-branchleft-jump.conf`
  (`root:root`, `0644`), the marker `/run/branchleft-jump-reload-owed` while a reload is owed, a
  reload of `ssh.service` when either file changed, a marker was left, or the old layout was
  removed, and the removal of the old hand-made files and their directory once the new ones have
  read back. No port, firewall rule, account or other sshd setting.
- Skipped in check mode, with the reason (ANS-10): the whole-configuration check, the reload and the
  read-back, because `sshd -t` and `sshd -T` read the files on disk, which a plan has not changed.
  The plan shows the live files against the wanted ones, destination by destination, in the key file
  and in sshd's `PermitOpen`, and each key. Whether sshd applies `AllowTcpForwarding local` is first
  proved at the apply.

## What it removes when a release stops managing the keys

A host that ran a release with `ci_jump_manage_keys` true and is then given one with it false (a
return to an older release, or the owner turning the flag off) keeps no login grant of the role's.
The role keeps a record of its own paths with the shared `owned_paths` module
(`ansible/patterns/owned_paths/README.md`, the one home of the rules) and removes, on a run whose
release no longer declares them, what the record lists. `tasks/_retire.yml` is the removal and
`tasks/_record.yml` the record; the order of the whole role is: report, guards (both accounts),
**removal**, the second account made if absent, writes, **record**.

- **What is recorded.** The two files of each account whose flag is true: the key file and the sshd
  drop-in (and the spool account's two, with its flag). `ci_jump_declared` in `vars/main.yml` is the
  one list, and it is the list of the paths the write steps place. A flag turned off takes its two
  files out of it, which is the whole of how a release stops delivering them. The record is written
  last, after every write succeeded, with the sha256 each file has then.
- **What is removed, and the proof.** Only a path that the record lists, that the release being
  applied does not declare, that sits in `/etc/ssh/authorized_keys.d` under a name starting
  `branchleft-jump` or in `/etc/ssh/sshd_config.d` under a name starting `40-branchleft-jump` or
  `41-branchleft-jump-spool`, that is a regular file reached through no link, and that still holds
  the bytes recorded. Everything else is left, whatever its name: another role's drop-ins
  (`host_baseline` writes `01-` and `02-`), the earlier hand-made `50-` drop-in, a file under the
  role's prefix that no record lists, and every path the `ci_login` role owns (its account's keys are in the account's own home and
  its sudoers entry is in `/etc/sudoers.d`, in no path of these roots). A file whose bytes changed
  since it was recorded is moved to `/var/lib/branchleft/owned_paths/quarantine/ci_jump/`, not
  deleted, and no longer grants; the run names it. The quarantine is never pruned, with one
  exception: when a failed check or reload puts such a file back, the copy this run just made is
  taken away if it holds exactly the bytes written back (the record still holds the old hash, so
  every retry would otherwise add one), together with this run's quarantine directory if that is
  then empty; a copy that differs, one an earlier run made and anything else in the quarantine
  are never touched.
- **The order, so sshd is never left unable to start or a grant half removed.** Plan; keep the files
  that are to go in memory; note that a reload is owed (`/run/branchleft-jump-reload-owed`, the same
  note the write step uses); remove, in the module's one step, the drop-in and the key file; check
  the whole configuration with `sshd -t`; reload `ssh.service`; take the note away. Removing a
  valid drop-in cannot make the configuration invalid, the key file and the drop-in go together
  before sshd is told, and a drop-in left naming a missing file grants nothing, so no moment
  grants anything the release did not declare. A failed check or reload puts every removed file
  back from memory with its mode, checks again, reloads only if that check passes, and stops the
  run naming the step; the note stays when sshd could not be reloaded, and the next run reloads. A
  run that dies after the removal and before the reload leaves the note, and the next run reloads.
  When no file was to go (a reload an earlier run left owed, on a host whose flag is true, and
  sshd refuses the configuration) the run stops the same way but says that nothing was removed and
  the reload is still owed, not that files were restored.
- **The directory.** `/etc/ssh/authorized_keys.d` is removed only when no flag declares a key
  file, the mark above is in it, and nothing else is. The mark is written by the run that makes the
  directory, never otherwise, and goes first, then the empty directory, with `rmdir`: never a
  recursive removal, so anything in the directory at that moment (a file the module refused to
  remove, one that arrived after the list was read) keeps it, and the run says in a warning that the
  directory is not empty and is left in place. The record cannot hold the
  directory (it is a root of the record, which the module never removes), so the mark is the role's
  proof that it made it. A directory that was already on the host when the role first ran has no
  mark and stays, empty and inert; so does one with anyone else's file in it.
- **A file the role cannot show it delivered is left.** With no record (a host that carried the files
  before this change) the module's first run on a host adopts and removes nothing. While the flag is
  true the write step places the files and the record adopts them, hash included. While it is
  false nothing is adopted and the files stay, and each run says so in a warning that names the
  path: a file with no record is never removed, because the role cannot tell the file it delivered
  from one an operator put there, and removing the wrong one is the failure this role must not have.
  The owner removes such a file by hand once, or turns the flag on and off again, which records it.
  A host with the record deleted while the module's marker is present stops the run with nothing
  changed (the module's rule); an operator who means to start again removes both files.
- **The first release with this change** records the files and removes nothing, on every host.
  Only the release after it can take away what it recorded, so a return to a release older than
  this one cannot: that release's role has no removal, and leaves the files as before.
- Check mode shows the plan: the files that would go and, when it would remove the directory, the
  mark and the directory. The check, the reload and the rollback are skipped there with the reason
  (ANS-10): `sshd -t` reads the files on disk, which a plan has not changed.

## How to test it

From the repository root, with Docker running and the tools installed as `ansible/README.md`
describes (the harness runs in CI, never against a host):

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/ci_jump
.venv/bin/python ansible/harness/run_harness.py ansible/roles/ci_jump --scenario refusals
cd ansible/roles/ci_jump && PYTHONPATH=library ../../../.venv/bin/python -m unittest discover -b -s tests/unit
```

- `default` starts from a container that runs systemd and the real OpenSSH server as `ssh.service`,
  laid out as the private runbook builds it by hand: a `nologin` account of a realistic name
  (lowercase words joined by a hyphen) whose home is `/nonexistent`, a root-owned key file in a
  directory named after it whose one line allows an address the new list will not, and a drop-in
  named after it with a `Match` block carrying that old address. It proves the role replaces both
  with the declared text at the new paths, removes the old ones, reloads sshd, and then, over real SSH connections: the key reaches the listed
  address and the jump host's own address on port 22 (the target's banner comes back); a live
  listener that is not on the list is refused, with sshd logging that it denied the forward; the
  listed address on another port is refused; **`ssh -R` is refused, for each key**; a key in no file
  and the replaced line's key are turned away; remote commands are not run. As a control, with a
  second address on the list the same connection goes through, and with the list put back it is
  refused again. It records what `sshd -T -C` evaluates for a user under another `Match` block, runs
  the report, and requires that no path under `/etc/ssh` holds the account's name; it applies the
  role once more in check mode and scans the log of every run (the check run over the host as the
  prepare left it, the converge, the idempotence run and that check run) for any key body and for the
  account's name, which must be in none of the output. Phase 1b makes the same forward cases through
  the pipeline's own client (`ssh -F` with a `jump_hop` stanza and `ProxyJump`) to a second account
  with its own key that runs `cat`: the listed target gives the standard input back, and the unlisted
  target, another port, the jump host's own loopback and a wrong or replaced key do not (see "Push
  hosts" below).
- `retire` applies the role with the flag true and then false, on the real sshd, and proves what
  "What it removes when a release stops managing the keys" says: both files and the directory
  the role made go, sshd is reloaded once and the jump key no longer reaches the listed address,
  files that are not the role's are untouched; a configuration sshd refuses leaves the previous
  files byte for byte with no reload and the note kept, and the run after it removes them; with no
  record the files stay and sshd is not reloaded; a key file changed by hand is quarantined, and
  twice-refused removals leave no quarantined copy of it behind; a reload left owed with nothing to
  remove fails saying so; a directory the role did not make, or with another file in it, stays. Run
  it with
  `.venv/bin/python ansible/harness/run_harness.py ansible/roles/ci_jump --scenario retire`.
- `spool` imports the host of `default` and adds the second account and two keys of its own. It
  applies the role with both accounts, then proves over real SSH connections what "The second
  account: spool" says it proves, through the pipeline's own client shape too. Run it with
  `.venv/bin/python ansible/harness/run_harness.py ansible/roles/ci_jump --scenario spool`.
- `refusals` applies the role once and then runs each guard alone against the bad input or the bad
  state, expecting the guard's own code, with a control beside each group that must be accepted. The
  read-back cases put a `Match` block ahead of the role's, which outranks it, or change a file or its
  owner, mode or directory behind the role's back, and run the read-back step alone. Two cases run
  the write step with a configuration that fails the whole check, and with a read-back sshd refuses,
  and each asserts what the rescue left. With the whole check failing the rescue's own check fails
  too, so sshd was not reloaded, the marker is still there and the new key file stays; with the
  read-back refused the rescue reloaded sshd (twice over the step: after the write and in the
  rescue), the marker is gone and the key file is the very bytes it was. Both require the rescue's
  own message, naming the step, and the previous drop-in as it was. A last play starts from the
  hand-made layout and runs:
  the first read-back failing (the old files are the very files that were there afterwards, and
  sshd was reloaded twice, once after the write and once in the rescue); the
  second read-back failing, made to happen by a test-only hook on `ssh.service` that puts the old
  drop-in back after the role removed it (the old files are back with the same checksum and the new
  files are gone, and sshd was reloaded three times: after the write, after the removal and in the
  rescue); in both failures the marker is gone; a success (the old layout and its directory gone,
  the new files in place, sshd reloaded exactly twice); and a marker left by a dead pull (the next run reloads sshd exactly once,
  the run after it not at all).
- `tests/unit/test_ci_jump_retire.py` replays the role's record and sweep tasks with the real
  `owned_paths` module on a temporary directory (the removal, the paths it never touches, the
  first run with and without a record, quarantine, a second run changing nothing);
  `test_ci_jump_retire_order.py` holds the order of the check, the reload and the rollback, read
  from the task file; `test_ci_jump_retire_tasks.py` runs the role's own directory, quarantine
  and failure-message tasks with `ansible-playbook` on a temporary tree (a directory that is not
  empty stays, a file that arrives late is never deleted, a quarantined copy goes only when it is
  the file put back); `test_ci_jump_retire_sabotage.py` breaks a copy of the role in twenty
  ways, one for each control, and requires the test that holds it to turn red.
- The unit tests run the module against a fake host: every code above, the parser, the report over
  hostile values with no account name in it, the read-back, and the reader's refusal of a link and a
  pipe.

## How it is delivered

Only through the gated workflow (ANS-17): the role is on the host's list in
`ansible/checks/host_roles.yml` and applied by `ansible/playbooks/HOST.yml`, directly after
`ci_login` on `edge1`. It is delivered in steps, and nothing about a host is read by an agent to write
it.

1. **The role, inert.** Merged with the flag false. The first gated plan for the host then prints the
   report: which accounts carry forwarding options, their destinations, whether each is in the
   owner's list, and fingerprints. The owner reads it against the runbook's hand-made layout.
   The owner seeds `ci_jump_user` on the host after the apply that delivers the seeding tool (see
   "How the account's name reaches the role"), and before the flag is turned on. Until then the
   plan warns and the role stays inert; with the flag true it stops at `ci_jump[user-missing]`.
2. **The data.** A change to `owner_vars/HOST.yml` alone: the host's own address, the destinations,
   the public keys and the flag true. The account's name is already on the host. With the old
   hand-made layout still there, the first apply migrates it as the migration above says. The owner must read the plan's check-mode lines before approving the apply: for each
   destination whether it is live and wanted, in the key file and in sshd, and for each key whether it
   is live and wanted, with a destination or key that would be removed named as such. The first apply
   reloads sshd and then proves, with sshd's own answer, that remote forwarding is off. If the report
   shows lines whose `permitopen` sets differ, the second step is not opened and the owner rules first.

**Recovery.** Once the jump pair is set, every host in `SSH_HOSTS` is reached through the jump,
`edge1` included. A destination list that drops or misspells a host fails the plan of every host
(one unreachable host fails them all), and the pull that would correct it is one of those plans, so
the correction cannot be delivered by the gated route. The role therefore refuses a list that lacks
the jump host's own address (`E-DEST-OWN`) before it writes, which is the one host the role can check
for itself; the other hosts are the owner's to keep equal to the host list, and the runbook's rule
("extend the set before the host joins the list") stands. If a wrong list does reach a host, the
way back is the runbook's hand edit of the two files, or the previous commit's files restored by the
owner. In the plan of the jump host itself the action relabels that host's address as `host N` or
`the jump host`, so the report cannot carry that one destination over to the owner's list character
for character: the owner supplies its exact spelling.

## The second account: spool

ops1's mail collector reaches the mail spool of each tenants host through `spool_paths`: one
supervised `ssh -N -L` per host, which dials the far host's sshd through edge-t as a `ProxyJump`
hop and carries the forward to the spool's drain port inside the far ssh session (the
`spool_paths` README, "What the path is"). The hop needs an account on edge-t, and it must not be
the CI account: that account's list holds the hosts the pipeline reaches, and its key is a secret
of the pipeline, so ops1's key must never open them. The role therefore manages a second account,
on `edget` only (`SPOOL_JUMP_HOSTS` in `ansible/checks/check_enrolment.py`), from its own
variables, with its own files, and with a destination list that holds the spool hosts and nothing
else.

- **Switched off again.** With `ci_jump_spool_manage_keys` back to `false`, the two files go, as
  any file a release stops declaring does (`_retire.yml`), and the account stays: a system account
  with `nologin` as its shell and `'*'` as its password field, and with no key file and no sshd
  drop-in it has no way in.
- **Its own files.** `/etc/ssh/authorized_keys.d/branchleft-jump-spool` and
  `/etc/ssh/sshd_config.d/41-branchleft-jump-spool.conf`, `root:root` at `0644`, made by the same
  steps as the first account's (guards, write, `sshd -t`, reload, read-back, with the same rollback
  on a failed check or read-back), from templates of their own. The first account's files, its
  reload marker and its migration of the hand-made layout are not touched: the first account's tasks
  are the ones that ran before, and `tests/unit/test_ci_jump_spool.py`, class `CiAccountIsUnchanged`,
  holds the text made for it to the text it had.
- **Its own list, and what the list may hold.** A destination is a private IPv4 address written
  plainly: a host name (`E-SPOOL-ADDRESS`), a public address, an address with leading zeros, and a
  loopback address on a real jump host (`E-SPOOL-LOOPBACK`) are refused, and the jump host's own
  address is refused (`E-SPOOL-OWN`), so the second account's key reaches the spool hosts' sshd and
  never the jump host's own sshd or any other host. The first account is the other way round: its
  list must hold the jump host's own address (`E-DEST-OWN`), because the runner reaches the jump host
  through itself. `ci_jump_spool_port` is the far host's sshd port, 22 unless the owner sets it, and
  is the one port on every key line's `permitopen` and in the block's `PermitOpen`.
- **Which port.** The drain port of the spool is not opened here. The path dials the far host's
  sshd through this account and opens the forward to the drain port inside that ssh session, on the
  far host's loopback, where the far host's own account (`spool_path_account`) lets its key open that
  port only. So the port this account opens is the far host's sshd port, and the spool port stays
  behind the far host's own control.
- **Judged, then made, then written.** `tasks/_guards_spool.yml` runs ahead of both writes, so an
  address on its list that is the jump host's own, a key the module refuses, or an account of the
  name that already has a shell that can run a command (`E-USER-SHELL`) stops the run with nothing
  written. The module plans with `account_made_by_role`, so a host without the account passes the
  judging. `tasks/_account_spool.yml` then makes the account, after every guard and the sweep of what
  an earlier release delivered (`_retire.yml`), and before any
  write, as a system account with no home directory (`/nonexistent`), `/usr/sbin/nologin` as its
  shell and `'*'` as its password field. A `'*'` matches no password, and unlike the `'!'` a locked
  field gets, some sshd builds on a host without PAM refuse a key for an account whose password is
  locked; this account exists only to take its key, so the `'*'` is the one that lets the key in. The
  same settings as edge_entry's account. The first account is never made by the role, and its absence
  is still `E-USER-ABSENT`. The module's `E-USER-FORBIDDEN` (the first account's name passed as an
  owned account) is still checked whenever the first account's name is known to the call.
- **The report.** It describes both accounts by index, as it describes any account, and takes both
  accounts' destinations as the owner's list; the second account's key file counts as managed.
  It prints the port of each destination as the key lines and sshd carry it.
- **Delivery, in steps, each a gated run.** (1) This change: inert. The plan's report shows both
  accounts. (2) No hand step: the account is made by the role when the flag is on. (3) A change to
  `owner_vars/edget.yml` alone: `ci_jump_spool_manage_keys: true`, the spool hosts' addresses, the
  port and ops1's public key. The plan prints no line of the second account (a
  task that names its result hides its output, and the secret-no-log baseline takes no new entry),
  so the owner reads the change in the diff of `owner_vars/edget.yml`, and the report's lines (each
  destination live against wanted, each key) once the apply has run. The apply
  reloads sshd and proves with sshd's own answer that remote forwarding is off for the account and
  that its `PermitOpen` is the list.
- **What proves it.** The unit tests (every code above with a control beside it); the `spool`
  scenario of the Molecule shard, over the real sshd: the second account's key reaches the spool host
  and refuses the first account's two listed addresses, the jump host's own sshd, its loopback and
  the spool host's other port, each logged by sshd as denied; the first account's key reaches its own
  list and is refused the spool host; each account's key is turned away from the other account; a
  control puts one more address on the second list and the connection goes through, and with the
  list put back it is refused again; the role refuses the second account named as the first with the
  first account's four files byte for byte as they were; neither account's name is in any path under
  `/etc/ssh` or in the log.

## The jump hosts: edge1 and edge-t

Two hosts apply this role, `edge1` and `edge-t` (the logical host `edget`), and the pipeline goes
through them in that order: the runner reaches edge1, then edge-t through edge1's jump account
(two hops, ws#2899). The role is the same on both. `ansible/checks/test_ci_jump_hosts.py` holds that:
every host in `JUMP_HOSTS` applies it as a plain role entry, and no part of the role names the host
or a group of hosts, so the real-sshd proof in `molecule/default` (a destination not on the list is
refused) is the proof for each. Only the data differs:

| List     | Holds                                                                                                  |
| -------- | ------------------------------------------------------------------------------------------------------ |
| edge1's  | the estate hosts, and edge-t's public address; never a tenants private address                         |
| edge-t's | edge-t's own private address (`TENANTS_HOST_IPS.edgeT`, which the role requires) and the tenants hosts |

The same test reads `TENANTS_HOST_IPS` from `hetzner-host/addressPlan.ts`, its one home, and
refuses a tenants private address in `owner_vars/edge1.yml` and an own address on edget that is not
edge-t's.

edge-t's owner values are in `owner_vars/edget.yml` (flag true, its own address, its
destinations and the second-hop key). The jump account on the host is never made by the role.
`ci_jump_user` is a key in the host's row of the `host_inputs` loader
(`ansible/roles/host_inputs/vars/main.yml`), set with `seed_host_inputs.py --host edget`; a
run stops at `host_inputs[file-missing]` while the host's inputs file is absent.

To give a further host this role, list `ci_jump` in its row of `ansible/checks/host_roles.yml`
(with `host_inputs` first), apply both roles in its playbook, add the host to `JUMP_HOSTS` in
`ansible/checks/check_enrolment.py`, give it an `owner_vars/HOST.yml` that ships the four variables
inert and a `ci_jump_user` key in its row of `host_inputs_required_by_host` and in
`ansible/tools/seed_host_inputs.py`. The role itself changes nothing: the constants are the same on
every jump host (the paths are host-local), and the account, the address, the destinations and the
keys are that host's own.

## Push hosts: demo1 and the tenant hosts behind a jump

A host in `pull_trigger_bundle_hosts` (`roles/pull_trigger/vars/main.yml`, `demo1` today) never opens
a connection. The gated run sends it the commit as a git bundle on standard input and asks it to
check or apply that, and the only way the runner reaches it is through a jump host. The route:

```text
runner  --ssh -F config -o ProxyJump=jump_hop-->  edge1 (the jump account's key line)  --port 22-->  demo1
```

- **The destination is demo1's public address.** demo1 sits in its own Hetzner project, shares no
  network with edge1, serves 80 and 443, and has SSH open to edge1's address alone. So edge1 reaches
  it on that public IPv4, and the owner's `ci_jump_destinations` in `owner_vars/edge1.yml` names it
  there, as it names edge-t's public address. This role takes the address as data and does not
  hold it; adding a further push host later is one more line of that list.
- **What the route guarantees.** The runner never connects to demo1 directly. demo1's SSH stays
  closed to everything but edge1. demo1 never initiates a connection: it receives the bundle on
  standard input and never fetches. The jump key can open a connection to port 22 of the listed
  addresses and nothing else, whichever client presents it.
- **A pushed host is a leaf, never a hop.** `ansible/checks/test_ci_jump_hosts.py` holds that no host
  in `pull_trigger_bundle_hosts` is in `JUMP_HOSTS` and that its playbook does not apply this role.
  The list is read from the pull_trigger role's vars, its one home.
- **Nothing in this role changes for it.** The destination list, the key lines and the sshd block
  are the same for every host behind the jump. The workflow side is shipped in github-workflows
  (the jump pair, the push list, the push playbook, the per-host key maps and, for the tenants
  hosts, the second hop), and the receiver on the host is the pull_trigger role's bundle mode.
- **Where each piece of the demo1 route lives.**
  - Applied by push: `pull_trigger_bundle_hosts` (`roles/pull_trigger/vars/main.yml`),
    `playbooks/demo1.yml` and `trust/demo1.yml`, enrolled by `check_enrolment.py`.
  - No inventory entry, by design: an inventory entry does not enrol a host
    (`inventories/README.md`), and a pushed host is named by the secret host list.
  - The jump lock allowing it: one line in `ci_jump_destinations` of `owner_vars/edge1.yml`, demo1's
    public address. That address is the owner's data and an agent never writes it.
  - The workflow reaching it: the pin in `.github/workflows/release.yml` and
    `ansible-drift-check.yml`, held at or above the floor `MIN_RELEASE` by `check_delivery.py`.
  - The host lists, the push list and the keys: secrets the owner sets (shapes next).
- **The secrets of the route, and their shapes.** A GitHub secret cannot be read back, so each is
  set whole, and its shape is what the workflow's own checks read before any host is contacted.
  - `SSH_HOSTS` (the `ansible-plan` and `ansible-hosts` environments, never the repository): one
    `user@host` per line, every host the run asks, pushed hosts included.
  - `SSH_PUSH_HOSTS` (the same two environments): one `user@host` per line, each also a line of
    `SSH_HOSTS`. Empty leaves every host on the pull route.
  - `SSH_HOST_CHECK_KEYS` (the `ansible-plan` environment, which the drift check runs in too): one
    JSON object, `{"user@host": "PRIVATE_KEY_TEXT"}`, each name an exact line of `SSH_HOSTS`.
  - `SSH_HOST_APPLY_KEYS` (the `ansible-hosts` environment, never the repository): the same shape,
    for the apply keys.

  A host with an entry in a map is reached with that key and no other. A host with no entry keeps
  the shared key (`SSH_CHECK_KEY`, `SSH_APPLY_KEY`). Within a map no key repeats, and none
  equals the shared key or a jump key, or the run stops before it contacts a host. A key's text is
  the whole private key, header and footer lines included, with its line breaks kept. Setting a map
  again replaces all of it, so the owner resubmits the entries already there. demo1's own CI key is
  one entry in each map, named by the same `ansible-ci@ADDRESS` line the host lists carry. The
  matching public keys are demo1's two forced-command lines on its CI account, which no role writes
  (demo1 takes no owner keys: rule R10).

What is proven where:

| What                                                                                                                                                                                                                                                                                                                                      | Where                                            |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| The jump key reaches a listed address and a command runs there, with the standard input carried, through the pipeline's own client shape (`ssh -F`, a `jump_hop` stanza, `ProxyJump`); an unlisted address, the listed address on another port and the jump host's own loopback are refused; a wrong or replaced key is denied at the hop | `molecule/default`, phase 1b, over the real sshd |
| A pushed host is not a hop                                                                                                                                                                                                                                                                                                                | `test_ci_jump_hosts.py`                          |

Phase 1b's far end is a second account on the same test sshd, with its own key, as a pushed host's CI
account is; it reads the standard input into `cat`, so the bytes the client sent are the proof that
the forward reached the target and not an absent listener. The owner's steps for demo1 itself (the
CI account and its key on the host, the address and public key in `owner_vars/edge1.yml`, the
repository secrets, the host lists) are in the private runbooks, not here.

## Named limits

- **Phase 1b copies the client's options, it does not import them.** Its `jump_hop` stanza mirrors
  `.github/actions/ssh-check-hosts/action.yml` in `branchLeft/github-workflows` at `v1.0.21`
  (`IdentitiesOnly`, `BatchMode`, `ForwardAgent no`, `ClearAllForwardings yes`, reached with
  `-F` and `-o ProxyJump=jump_hop`). It cannot be imported across repositories, and
  `tools/ssh_jump_proof.py` in github-workflows is the authority for the client side. Here only this
  role's sshd side is proven against those options. The stanza does not check host keys, which the
  action pins in its own `known_hosts`.
- **The `sshd -T -C` check uses the jump host's own address as the client address.** The jump key is
  used from runners that have no fixed address, so a `Match` block keyed on a real runner address is
  not seen. A `Match` on the user, the group or the host name is.
- **The old layout is found by the runbook's naming.** The migration removes
  `/etc/ssh/ACCOUNT/authorized_keys`, that directory when it is then empty, and
  `/etc/ssh/sshd_config.d/50-branchleft-ACCOUNT.conf`, and nothing else. A host whose hand-made files
  are named otherwise keeps them: the new drop-in outranks the old one (`40-` before `50-`), but a
  file the role does not know stays on the host for the owner to remove.
- **sshd is read, not edited, beyond the one drop-in.** If another configuration disables
  forwarding, runs a keys command, or has a `Match` block ahead of the role's that changes a setting
  of the account, the role refuses and stays refused until the owner clears it; it will not edit
  `sshd_config` or another drop-in.
- **A return to a release older than the removal cannot clean up.** That release's role has no
  removal, so the files stay as before; only a release that carries `_retire.yml` takes away what
  the record lists. The first release that carries it records and removes nothing.
- **A file with no record is left in place** while the flag is false, with a warning each run.
- **A key directory that predates the mark is never removed.** It stays, empty and inert.
- **A run that dies while the files are first delivered** leaves them recorded as pending (the
  module's rule): a later release without the keys leaves them and names them, and does not
  remove them, because nothing shows the role delivered them.
- **A key body is checked for shape, not for being the right key.** A decoded blob of the right type
  is a valid key; a wrong one locks the pipeline out of the jump.
- **The report's code is a copy of the plan scan's pattern.** The module carries `SCAN_PATTERN`,
  copied from `branchLeft/github-workflows`, `.github/actions/ssh-check-hosts/action.yml` line 434 at
  tag v1.0.19, and withholds any line of its own that the pattern would match. A change of the
  original is not seen until a test holds the two equal.
- **Only the last part of a path is opened without following a link.** A link in a directory above a
  key file is followed; the report prints through the closed vocabulary only, so what it could reach
  is never shown.

## How to change it safely

Change the tasks, the module, the argument spec, the defaults, the templates, the owner's files and
the molecule plays together. Run the unit tests and both scenarios, and break the control you touched
to see its test fail: the remote-forwarding refusal over real SSH (`molecule/default`), the guard
cases (`molecule/refusals`) and `ansible/checks/test_ci_jump_pins.py` each have a red state to see. Do
not let another role write this account's keys, do not make the role take a destination per key, and
do not print the account's name.
