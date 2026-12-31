# host_age_identity

Gives a host its own age key pair, made on the host, and publishes only the public half at a fixed
path. It is the first step of the "encrypt to each host" design: a value that a host must receive is
encrypted to that host's public key, and only that host can decrypt it.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

1. When `host_age_identity_enabled` is false (the default) it includes no task. A playbook that does
   not turn it on changes nothing on the host.
2. Installs `age` from the Debian archive (not in check mode).
3. Makes `/etc/branchleft/host-age`, root-only, mode 0700.
4. Makes the identity `/etc/branchleft/host-age/identity.txt` once, with `age-keygen -pq -o` (a post-quantum identity; needs age 1.3.0 or later), and only
   while that file is absent. The task has `creates:` on the same path and is `no_log`, `diff: false`.
5. Keeps the identity mode 0600 by changing only its mode and owner. No content is written, so an
   identity that is already there stays byte-identical.
6. Derives the public half with `age-keygen -y` and publishes it at `/etc/branchleft/host-age.pub`
   (root, mode 0644). Only that file is world-readable.

It does not copy, fetch or print the identity, does not reach any other host, and does not turn itself on
for any host. Its one read of the identity is `age -d -i` on the values sealed to it (section "Sealed
values"), whose output is written root-only, in memory, removed before the role ends, and never printed.
Each host's playbook must set the switch, which the owner does per host.

## Files, per host

| Path                                    | Owner | Mode | Holds                                       |
| --------------------------------------- | ----- | ---- | ------------------------------------------- |
| `/etc/branchleft/host-age`              | root  | 0700 | the directory                               |
| `/etc/branchleft/host-age/identity.txt` | root  | 0600 | the private identity, never leaves the host |
| `/etc/branchleft/host-age.pub`          | root  | 0644 | the public key only                         |

## Variables

| Variable                           | Default                                 | Meaning                                          |
| ---------------------------------- | --------------------------------------- | ------------------------------------------------ |
| `host_age_identity_enabled`        | `false`                                 | the owner's per-host switch                      |
| `host_age_identity_dir`            | `/etc/branchleft/host-age`              | directory of the identity                        |
| `host_age_identity_file`           | `/etc/branchleft/host-age/identity.txt` | the private identity                             |
| `host_age_identity_public_file`    | `/etc/branchleft/host-age.pub`          | the public half, read by host-look               |
| `host_age_identity_version`        | `v1.3.2`                                | the upstream age release installed (linux-amd64) |
| `host_age_identity_archive_sha256` | `cbe24006…ac10`                         | sha256 of that release archive                   |

## Tests

`tests/unit/test_host_age_identity.py` reads the role's YAML and holds the rules the behaviour
depends on: the switch is off by default, the identity is made only when absent with `creates:`, no
task writes the identity's content, the key tasks are `no_log` and `diff: false`, and only the public
file is world-readable.

## Sealed values

A value a host must receive is sealed on the owner's machine to the host's public key, committed as
`files/sealed/<host>/<name>.age`, and listed in `host_age_identity_sealed`. Each entry states `name`, `src`
(the file under `files/`), `dest` (always `/etc/branchleft/sealed/<name>`), `owner`, `group` and `mode`,
and only one of these pairs is allowed, read by one group at most:

| access (owner, group, mode)         | who can read it                 |
| ----------------------------------- | ------------------------------- |
| root, root, 0600                    | root only                       |
| root, provisioning-controller, 0640 | root and the controller's group |

`provisioning-controller` is for ops1 only: that group exists only there, and the tool refuses it for any other host.

The first task refuses any entry outside this list before anything is copied.

**Sealing (the owner's one command).** The owner runs `ansible/tools/seal_host_value.py` on their own Mac.
No login is needed, and `gh` is not used:

    python3 -I ansible/tools/seal_host_value.py HOST NAME:ACCESS [NAME:ACCESS ...] [--replace]

It is run from a clean checkout of `main`. `-I` keeps python from loading any other file of the folder as one of
its own modules. A change to the program needs the owner's approval (`.github/CODEOWNERS`).

HOST is one of `ops1`, `db1`, `edge1`, `app1` and `micros1`, the hosts this role may run on (`HOST_AGE_IDENTITY_HOSTS`
in the enrolment check, which every host's list in `checks/host_roles/` must match). ACCESS is `root` or
`provisioning-controller` (ops1 only).

The recipient is the committed file `files/sealed/HOST/recipient.pub`. It holds the host's public key, and an
agent records it from the newest `host-look.yml` run. The program refuses if that file is missing or malformed.

The program checks everything before it asks anything: the host, each name and access, a name given twice,
an existing file, and whether `age` runs in this account. One bad item stops the whole run. It then shows the
host, the key, its sha256 and the names, and asks for `yes` once.

Each value is typed on its own line and ends when you press Enter. Nothing is echoed. After each value the
program says how many characters it read, never the value. A paste of more than one line stops the run, and so
does a control key such as Backspace among the characters. Nothing is sealed in either case, and the rest of the
paste is thrown away, so it never reaches the screen or the shell.

The program writes no file. When every value is sealed, it prints one block per value on standard output.
Copy the whole text, from the first `SEALED` line to the last `END` line, into the card. An agent then runs
`ansible/tools/sealed_files.py place HOST` on that text. It writes `files/sealed/HOST/NAME.age` for each block,
and prints the entries for `host_age_identity_sealed`. An agent then opens the pull request, and the owner merges it.

An existing sealed file is refused. To replace one on purpose, the owner adds `--replace`. Rotate the
credential at its source first: the old file stays in git history.

Entries go only in that host's `ansible/owner_vars/<host>.yml`, never in a play's or a role's vars,
a group file or a trust file. A host's playbook must load that file through `vars_files` before it can
hold an entry: `db1` and `app1` do not load theirs yet, so neither can hold one until they do.

**The access word.** What is sealed is one line, `branchleft-sealed-v1 access=<word>`, then the value. The
word is the entry's group, so a file sealed as `root` and listed with the controller's group (or the other
way round) is refused by name before anything is installed.

**Decrypting (on the host).** When an entry names the controller's group the role makes that system group first (`provisioning_controller_host` makes the same group later, with the same arguments), and any owner or group an entry names that the host does not have is refused by name before anything is opened. Before the first decrypt the role checks that the `age` program runs and that the host's identity is a root-only regular file (mode 0600); if either check fails the play stops, because a broken tool or key is not a problem with one value. The role makes `/etc/branchleft/sealed/` (root, mode 0711: traverse only; each value carries its own owner, group and mode). It copies each file and decrypts it into a root-only folder under `/run` (memory). Then each value is judged on its own, in list order, as one of five states:

| state          | meaning                                                                                                        |
| -------------- | -------------------------------------------------------------------------------------------------------------- |
| `ok`           | this identity opened it, its first line is its entry's access word, and it has a value that is not blank       |
| `not-opened`   | this identity does not open it, or it is damaged (judged by exit status; its partial output is removed unread) |
| `wrong-access` | its first line is not `branchleft-sealed-v1 access=<the entry's group>`                                        |
| `empty`        | nothing follows its first line                                                                                 |
| `blank`        | only whitespace follows its first line                                                                         |

Only the `ok` values are installed. Each one is made in a root-only staging folder (`/etc/branchleft/sealed/.staging`, 0700) with its entry's owner, group and mode, and renamed to its `dest`, so no account can read a value before its final attributes and a stop leaves nothing at `dest`. A value that is not `ok` is not installed and its `dest` is not touched: an older good file there stays byte for byte, with its owner and mode, and with no older file none is made. No partial file is ever written. The other values are still installed, and the play goes on.

The play prints one debug line per refused value, with its name, its state, and whether an older file was kept or none is there. It writes `/etc/branchleft/sealed-status` (root:root 0644, written atomically, changed only when its content changes): one line per listed value, in list order, `<name> <state> <new|kept|none>`. `new` means the destination holds this value now; `kept` means an older file stayed; `none` means nothing is there. When the list is empty the status file is removed. The same facts are written as a textfile metric, `/var/lib/branchleft/backup-worker-exporter/sealed_values.prom` (`branchleft_sealed_value_refused{name="NAME",state="STATE"}`, 1 when refused and 0 when opened): root:root 0644, written atomically and only when that folder is already there, a root-owned folder that is not a link. The role never makes the folder, which node_exporter makes; without it nothing is written and the play goes on. A write that fails prints a line and the play goes on. Writing the metric is never reported as a change. The metric is removed with the status file when the list is empty. Check mode writes nothing. It sets two facts for later roles of the same play: `host_age_identity_sealed_ok` (the names whose state is `ok`) and `host_age_identity_sealed_judged` (true after a real run; false in check mode or when the switch is off, so a later role can tell "refused" from "not looked at"). Both are set on every path. Check mode decrypts nothing: it writes no value, no status file and no staging folder.

No task prints or logs a value (`no_log`, `diff: false`), and the debug line and the status file hold only names and states. Values are bytes: a trailing newline or a non-text byte is kept. The `always` section removes the working and staging folders whether the play passed or failed, and leaves the `.age` copies in the identity's folder as they were.

**What a role that uses a sealed value must do.** A role that needs a sealed value may take it in one of two ways, and either is correct:

- read the facts: take the value only when its name is in `host_age_identity_sealed_ok`; or
- read the installed file at `/etc/branchleft/sealed/<name>`, and treat a missing file as "off".

In both cases, when the value is not usable, keep its service off, say so in one line, and do not fail the play. In check mode, judge nothing. A file read at its path may be an older value that was kept, not the value this run would install: the status file (`/etc/branchleft/sealed-status`) tells which, and a service already running on an older kept value is left as it is.

**Tested end to end.** The Molecule scenario runs the owner's own command on a pseudo-terminal, with two made-up
values in one run and no `gh` in the container. The agent's placing tool writes the files, and the role opens
them. It then makes values with a second key, with a cut armored file, an empty value and a blank value. One role
run lists five bad values and one good one: the play passes, only the good value is installed, and the status file
holds the six right lines. Another case replaces a good value's file with one that does not open: the old file stays
byte for byte and the status says `not-opened kept`. A last case moves the `age` program aside and checks that the
play stops before any value is opened. The scenario also checks the owners and modes, that no plaintext is left
behind, and that no value reaches the log or the owner's screen. It has the container's `age` seal made-up text to
each committed recipient, so a recipient that `age` refuses fails the run.

**What is public for good.** A sealed file is public once committed: it is ciphertext for this host's
key, and anyone with the repository can read it. If ops1's private identity ever leaked, every value ever
sealed to that key could be opened from the repository. Then each of those values must be replaced at its
source (the service that issues it), not only resealed: a new key pair is made for the host (the owner removes the
identity file and the published public half together, since the role refuses to make a new identity beside an
old public half; the next apply makes and publishes a new pair), every sealed file is
resealed to the new key with the same card, and the old values are revoked where they are used.
