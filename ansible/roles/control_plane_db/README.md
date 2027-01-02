# control_plane_db

This role runs the control plane's three one-off steps on its host: apply a pending
database migration, run the identity reconciler, and create the portal database with
its roles and logins. Each step runs only when it is asked for by name and confirmed,
and each is recorded so that it does not run twice by accident.

It also delivers the migrations of the image the control plane is about to deploy, in a plain
apply, with no step for the owner. That is the one thing a plain apply does beyond the input
directory, and it is described in "The delivery's migration" below.

This README follows the order the standard sets for a role README (ANS-14). It is
written for a maintainer who has not seen the role before.

## What the role does, and what it does not

On a **plain apply** it makes one directory, `/etc/branchleft/control-plane/provision`
(root, group 1000, mode 0750), where the owner places a step's inputs, and it runs no
step. It refuses to build under a configuration directory that is not root's or is open to
others. The role runs before `control_plane` (see "How it is delivered"), so on a host that role has
not reached the directory is absent, and the plain apply then makes no input directory and migrates
nothing; the next apply does. A plain apply that deploys the migration image also runs the delivery's migration
(next section). Nothing else changes, so a second plain apply reports no change.

On a **step request** it runs one of three steps, each in the applications image, as a
one-off container on the stack's network (or the host's, for the reconciler):

| Step        | What it does                                                                                                                                                           | Inputs the owner places                                                                       |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `migrate`   | Applies the pending migrations with the image's `--migrate-only` mode, connecting as the migration login, never as the administrator. It creates no role, no password. | `migrator-url`                                                                                |
| `identity`  | Renders the reconciler's configuration, runs it against the sign-in service, installs its identifiers.                                                                 | none (the token is the sign-in service's own file)                                            |
| `provision` | Creates the database, schema, roles and logins (the migration login among them), then writes the two connection URL files.                                             | `admin-url`, `tenant-password`, `owner-password`, `provisioner-password`, `migrator-password` |

## The delivery's migration

The owner's ruling of 27 Nov 2026:
"The delivery creates the migration login itself, using the admin password ops1 already holds, and
keeps its credential root-only". There is no step for the owner, ever. A plain apply, before the
`control_plane` role runs its deploy wrapper, does this (`tasks/_deliver.yml`):

1. It runs only when `control_plane_app_image` (the image the `control_plane` role gives the deploy
   wrapper) is the migration image, `control_plane_db_apps_image`, and only while that digest has no
   `migrate-<digest>` marker. A host that pins no image, or another one, migrates nothing; the same digest
   is migrated once.
2. It looks at the `db` container. Every case in which the migration of the digest cannot complete stops the
   apply here, before the `control_plane` role moves the stack onto the image, and names the reason: the
   configuration directory is absent, the database is not running (the first provision of a new stack stays
   the owner's step), or the database is not running on the access rules the stack delivered (the check
   `provision` makes, `tasks/_hba.yml`, over the four logins this migration connects as and
   not the documents reader, the prospect login or the account maker login, whose rules only the `control_plane` role's
   later delivery can bring: the delivery runs before that role, so a rule added in the same apply is never in the
   host's copy yet; `provision` still requires all seven). Nothing is held back: the stack never starts a digest whose marker is absent.
3. It makes the migration login with the module `control_plane_db_login`: a login that is not a superuser,
   cannot create roles or databases, and has no BYPASSRLS or replication; its password is a SCRAM-SHA-256
   verifier made by the module and sent over standard input of `docker exec ... psql` in the `db` container,
   whose own `POSTGRES_PASSWORD` is the administrator's password (the same value `/etc/branchleft/control-plane.env`
   holds). No password or verifier is in an argument, an environment of this host, the output or the log. It
   hands the `portal` database and every object the administrator owns in it to the login, so the login is
   the schema's owner. It writes the login's URL to `/etc/branchleft/control-plane/migrator-database-url`
   (root, root, 0600). It changes nothing when the server and the file already agree, and gives the login a new
   password only when the file is absent or no longer matches the server's verifier. A superuser of that name, or
   one that is a member of another role, is refused and never altered. The administrator's SQL runs with the search
   path pinned to the catalogs, because the login owns the database it runs in.
4. It stages a copy of that file where the image's user can read it (`provision/migrator-url`, root, group 1000,
   0640), then, when the image carries the mode, brings the database up to the principals the image's manifest names
   (`tasks/_principals.yml`, below), runs the migrate step's own tasks on the copy, and removes the copy on every way
   out. The credential file itself is never mounted into a container.
5. A plan (check mode) reads the server and the file, changes neither, and reports that the migrations would be
   applied.

### Principals the database lacks

The image's `--migrate-only` mode creates no role, and refuses when a principal its manifest names is absent. A
database provisioned before the provisioner or prospect principals existed lacks them, and the full `provision`
needs every login's password and rotates the passwords the running applications hold, so it cannot be the
delivery's. So, between staging the copy and the migration, the delivery runs the image's own `--add-principals`
mode (`tasks/_principals.yml`), which creates every principal the manifest names and the server lacks, gives it what
the manifest grants on what exists, and applies the pending migrations. The role holds no list of principals and no
SQL: the program holds the manifest, and with none absent it reads and writes nothing.

- The program needs the administrator's connection URL. The module `control_plane_db_admin_run` reads the
  administrator's password from the `db` container's own environment (the same `POSTGRES_PASSWORD` the login module
  uses), builds the URL in memory and gives it to the program on standard input (`PORTAL_ADMIN_URL_FILE=/dev/stdin`).
  The URL is never a file, an argument, an environment variable or a variable of the play, and is removed from what the
  program printed. The migrator's URL is the staged copy, mounted read-only like the migrate step's.
- A login the program creates has a password the delivery holds. Before the program runs, the module
  `control_plane_db_new_login` asks the server (as the administrator, through the `db` container, the same way)
  whether each of the four logins the mode can add, `portal_provisioner_login`, `portal_prospect_login`, `portal_documents_reader_login` and `portal_account_maker_login`, exists. For a
  login that does not, it makes a password, keeps it in a connection URL file (`provisioner-database-url`,
  `prospect-database-url`: root:root 0600 as made, in the configuration directory; see below for the one a container
  reads; the documents reader's `documents-reader-database-url` is root, group 1000, 0640, because the provisioning
  service reads it by file as a compose secret) and stages the password as the file the program is told about
  (`provision/provisioner-new-password`, `provision/prospect-new-password`,
  `provision/documents-reader-new-password` and `provision/account-maker-new-password`: root, group 1000, 0640 (the
  account maker's `account-maker-database-url` is kept the same way), not the names a full provision reads, and removed on every
  way out). The program creates the login with that password. A login that exists is not touched: its password is not
  read, set, rotated or replaced, no file is made for it, nothing of it is mounted, and a credential file that
  exists is left as it is, with one exception: a login whose entry in `control_plane_db_new_logins` says
  `reissue_without_file` (the prospect login, the documents reader and the account maker), that exists and has no credential file.
  An older image made it with a password no one holds, so the module gives it a new random password (sent as a
  SCRAM-SHA-256 verifier, in no argument, log or output), then writes the credential file with the same owner,
  group, mode and format as a new login's. Nothing is staged, as the program does not set the password of a login
  that exists. The server is changed first and the file after it, so a failure between the two is found and repaired
  by the next run. The provisioner login is not reissued: a full `provision` creates it with the password the owner
  placed and saved, and writes no URL file for it, so an existing provisioner login with no file is one the owner
  holds. A credential file that names the login and is well formed while the login is still absent
  (a run that stopped before the program created it) keeps its password, so a retry never makes a second one.
  Nothing deployed connects as the provisioner login today (the provisioning controller on ops1 holds HTTP credentials
  only, and the lifecycle worker that would use it is not built); the credential is kept so that the first thing
  that does need none of the owner's hands. The prospect login is the front door's, and its credential is the one
  kept credential a container reads (next paragraph). The documents reader is the exception: it can read the published
  documents and the acceptance kinds and versions, nothing else, and its rule is in `pg_hba.conf`, so the provisioning
  service's documents gate connects as it from the file the delivery kept.
- **The front door's credential.** The front door (the control plane's `frontdoor` service) mounts
  `prospect-database-url` as a read-only secret and reads it as the applications image's user, through the group, as
  the console reads its own connection file. So a plain apply, after the delivery above and whether or not a
  migration ran, looks at that file and, when it exists, sets it to root:1000 0640 (`tasks/main.yml`, the two tasks
  after the delivery). It sets attributes only and never reads the content. A file the delivery made root:root 0600,
  or one kept before the front door existed, is brought to the same state by the next apply, and a second apply changes
  nothing. A file that is absent is left absent: the `control_plane` role refuses to start the stack with the front
  door and no credential, by name. No other kept credential is given a group or a mode.
- A run that does not end clean (the program's refusal, or a `db` container with no password) stops the apply by
  name before the migration, leaves no staged copy and no marker, and the stack is not moved.
- An image that predates the mode skips the step (the image check is optional here), and the migration then refuses by
  name as before. The marker is the migration's, so the step runs once per digest.

Applied migrations cannot be rolled back. The control C11 below does not apply to this one login, by that
ruling: the host holds a standing, root-only credential of the schema-owning login.

The grants themselves are not written here. The image's program holds a closed manifest
of every role, login, grant and default privilege, checks the server against it before
and after it acts, and refuses to repair anything that differs. The role does not carry
SQL. What the role controls is who can reach the program's inputs, what the container is
allowed, and whether a step may run at all.

Before `provision` reads any input it checks the database's access rules (`tasks/_hba.yml`).
It reads the `pg_hba.conf` the `control_plane` role delivered and requires an accepting rule
for each of the seven portal logins in it (the tenant, owner, provisioner, migrator, documents reader, prospect and account maker logins).
It then reads the file the running `db` container
actually holds, with `docker exec ... cat`, and requires it to equal the delivered file byte
for byte. It then asks the server what it has loaded (`files/server_loaded_hba.sh`, run inside
the `db` container with the container's own `POSTGRES_PASSWORD`, which the role never holds):
the server's `hba_file` setting must be that file, `pg_hba_file_rules` must show no error, and
`pg_conf_load_time()` must be later, in whole seconds, than the file's last modification and
change times. The program connects as the provisioner login and as the migration login after its
transaction commits, so a database without either rule would create the roles and then be
refused its own proof, leaving no marker. The stack mounts the file's directory
(`postgres/`) into the container, and the `control_plane` role reloads the server after
every deploy, so a delivered file is the one in force without a hand step. The two reads
prove different things. The byte comparison proves the container sees the delivered file, and
refuses a container still on the old single-file mount. It does not prove the server loaded
it: the container sees a delivered file at once, whether or not the reload ran. The server
read proves that, and refuses by name the case where an apply delivered a changed file and
failed before its reload. `pg_hba_file_rules` alone could not show it, because that view reads
the file on disk each time it is queried, not the copy the server loaded; so the proof is the
load time against the file's times, with the view only to show the file parses. A reload in the
same second as the delivery is refused, not guessed at, which fails closed. Each refusal names
the cause and says to ask for the `control_plane` apply, not to reload or recreate the `db`
container by hand. Neither read involves a secret the role holds.

It does not generate or choose a secret, create the sign-in service's token, restart a
service, write the deploy wrapper's pin, apply itself to a host, or wire itself into a
host's playbook or into the gated pull's step allow-list. Wiring is separate work, and for
ops1 it is done (`playbooks/ops1.yml`, `owner_vars/ops1.yml`, `checks/host_roles.yml`).

## Who holds what

Each login of the control-plane database, what it can do, where it is defined and how it is
reached. The role holds no SQL; the grants are the applications image's closed manifest
(`portal/data/provision/manifest.ts` in the Ghost platform repository), which the program
checks before and after it acts and refuses to repair.

| Login                           | What it can do                                                                                                                                    | Defined by                                                                                                    | Reached how                                                                                                                                                                               |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `postgres` (administrator)      | Everything. `provision` runs as it for the steps that need a superuser (creating roles and the database); `migrate` does not.                     | The `db` image's first start                                                                                  | `admin-url`, owner-placed, read by one container, removed on every exit; `pg_hba.conf`: three databases                                                                                   |
| `zitadel`                       | Owns its own database and runs the sign-in service's own setup migrations there (so it holds DDL there).                                          | The sign-in service's `init` phase, run once by the owner                                                     | The stack network; `pg_hba.conf`: its own database only                                                                                                                                   |
| `portal_tenant_login`           | Member of `portal_tenant` alone: the tenant portal's access; no BYPASSRLS; nothing beyond the manifest.                                           | The program's manifest, created by `provision`                                                                | The tenant portal's URL file; `pg_hba.conf`: `portal` only                                                                                                                                |
| `portal_owner_login`            | Member of `portal_owner` alone: the operator console's access; the role (not the login) with BYPASSRLS.                                           | The program's manifest, created by `provision`                                                                | The console's URL file; `pg_hba.conf`: `portal` only                                                                                                                                      |
| `portal_provisioner_login`      | Member of `portal_provisioner` alone: INSERT and SELECT on the demo-state and hostname-register tables only.                                      | The program's manifest, created by `provision`, or by the delivery's principals step with a password it keeps | `provisioner-database-url` when the delivery created it, else none; provisioning connects as it once; `pg_hba.conf`: `portal` only                                                        |
| `portal_prospect_login`         | Member of `portal_prospect`: INSERT on demo, extension and end requests; SELECT of 3 columns of its own request; EXECUTE `portal.accept_signup`.  | The program's manifest, created by the delivery's principals step on a database that lacked it                | `prospect-database-url`, kept by the delivery and set to root:1000 0640 for the front door to read; `pg_hba.conf` admits it to the `portal` database only                                 |
| `portal_account_maker_login`    | Member of `portal_account_maker` alone: reads and deletes rows of `portal.account_request` and nothing else.                                      | The program's manifest, created by the delivery's principals step on a database that lacked it                | `account-maker-database-url`, root:1000 0640, kept by the delivery and read by the account-maker program as a file; `pg_hba.conf` admits it to the `portal` database only                 |
| `portal_documents_reader_login` | Member of `portal_documents_reader` alone: SELECT on the published documents and on the tenant, kind and version columns of the acceptances only. | The program's manifest, created by the delivery's principals step on a database that lacked it                | `documents-reader-database-url`, root:1000 0640, kept by the delivery and read by the provisioning service as a compose secret; `pg_hba.conf`: `portal` only                              |
| `portal_migrator_login`         | Not a superuser, no BYPASSRLS. Owns the `portal` database and its objects: applies migrations and the manifest's grants, and nothing else.        | The delivery's module `control_plane_db_login`, or the program's manifest through `provision`                 | `migrator-database-url`, root:root 0600, made by the delivery and staged as `migrator-url` for each migration then removed; `provision` connects as it once; `pg_hba.conf`: `portal` only |

The migration role is the migration login, `portal_migrator_login`, and not the administrator.
`migrate` is given its URL alone (`migrator-url`): the administrator's file is neither checked,
mounted nor named in that step, and the program, which connects only as the login its URL names,
refuses a URL that names another. For a `migrate` the owner requests by hand, the owner places the URL and the
step removes it on every way out. For the delivery, the credential is the root-only file the delivery's
module keeps (`migrator-database-url`), staged as that URL for the run and removed. The one standing file on
the host that holds the credential of the login that owns the schema is that root-only one (the owner's ruling
above). The administrator still runs the first steps of `provision` (it creates the
roles and the database, which only a superuser can), through the owner-placed `admin-url`, which
the step also removes on every exit. Neither credential is given to a runtime service
(`hetzner/provision/test_control_plane_stack.py` fails if a compose service names either). The
manifest, the attributes of the login and the program's pre- and post-checks that refuse a server
which differs are the Ghost platform repository's; this role holds the login's name only.

What bounds each login is two things the repository tests. `pg_hba.conf` admits each login to
its own database and refuses every other pair, shown against a real PostgreSQL by
`hetzner/provision/test_control_plane_hba_server.py`. That test also shows the migration login,
made on that server with Postgres' defaults, refused a role creation, a read of `pg_authid` and an
`alter system`, and allowed all three on a control server where it is a superuser (a named limit,
below). The tenant login's lack of DDL is shown
by the program's own boundary check (a tenant login creating in the `public` schema must be
refused), which is cited and not copied. The owner and provisioner logins are not probed for
DDL there; the manifest's ACL checks cover their schema rights. The zitadel login's rights inside its
own database are the vendor's, not ours to narrow: it is bounded by `pg_hba.conf` alone, and that is a
named limit below.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the inputs and
[`defaults/main.yml`](defaults/main.yml) holds the same defaults. No input is a secret.

| Variable                              | Default | Meaning                                                                                                                                                                        |
| ------------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `control_plane_db_step`               | empty   | The step this run confirms. The gated pull sets it on the command line. Never in an inventory.                                                                                 |
| `control_plane_db_apps_image`         | empty   | The applications image, `NAME@sha256:` and 64 hex digits. Required by every step. Set for ops1 in `owner_vars/ops1.yml`.                                                       |
| `control_plane_app_image`             | empty   | Read, not owned: the image the `control_plane` role deploys. When it equals the migration image, a plain apply migrates it (see above). Set for ops1 in `owner_vars/ops1.yml`. |
| `control_plane_db_identity_hostnames` | empty   | `console`, `portal`, `frontdoor` and `identity` hostnames. Required by `identity`.                                                                                             |
| `control_plane_db_identity_tenants`   | `[]`    | The reconciler's tenant list. Empty. See the limits.                                                                                                                           |

The fixed values (every path, the modes, the logins, the patterns an image, a password
and a hostname must match) are in `vars/main.yml`, not in the interface, so an inventory
cannot loosen them.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that
  version.
- No collection beyond `ansible.builtin`.
- Target: the control-plane host, with Docker, after the `control_plane` role has run:
  `/etc/branchleft/control-plane` must exist as a directory of root with mode 0750.
- An applications image that carries the migration login (`migrate` checks for
  `PORTAL_MIGRATOR_URL_FILE` and `provision` for `PORTAL_MIGRATOR_PASSWORD_FILE` before it runs
  the step), which also carries the `--migrate-only` mode and the provisioner login.

## What it changes on a host

- `/etc/branchleft/control-plane/provision` (root, group 1000, 0750), on every apply.
- `/etc/branchleft/control-plane/migrator-database-url` (root, root, 0600): the migration login's URL, made
  by the delivery and kept (the owner's ruling; see C11). The delivery also makes the login and hands the
  `portal` database and what the administrator owns in it to the login on the server, which no later run undoes.
- `/var/lib/branchleft/control-plane-db` (root, 0755) and one marker in it per step that
  ran: `migrate-<digest>`, `identity-<hash>` and `provision-migrator`, each root, 0644,
  holding its own name. The provision marker is not the step's id: the program now also
  creates the migration login, and a changed effect needs a new key (see "How to change it
  safely"), so a host that ran the earlier provision reaches the program on its next request
  and is refused by name (the program's refusal of an ownership that differs) instead of
  being skipped silently.
- `provision`: `/etc/branchleft/control-plane/portal-database-url` (the tenant login) and
  `console-database-url` (the owner login), each root, group 1000, 0640.
- `identity`: `/etc/branchleft/control-plane/identity-outputs.json` (root, group 1000,
  0640), and, while it runs, the working directory
  `/var/lib/branchleft/control-plane/reconciler-work` (uid 1000, 0700).
- It removes the `migrator-url` (owner-placed, or staged by the delivery) on every way out of `migrate`,
  `admin-url` on every way out of `provision`, and the four password files (the migrator's among them) once
  `provision` is recorded. The one standing file holding the migration login's credential is the delivery's
  root-only `migrator-database-url`.
- Containers are started with `--rm` and leave nothing. No package, user, service, port
  or firewall rule.

## The guard

A step has two conditions and both must hold.

1. **The tag.** Each step is imported with the tags `never` and `control_plane_db_<id>`.
   Ansible runs a `never` task only when its tag is named with `--tags`. A plain apply
   and `--tags all` skip it.
2. **The confirmation.** `control_plane_db_step` must equal the step's id. A step named
   by its tag without it stops with a message that begins `REFUSED:`. The gated pull
   sets both from one request, and refuses an id that is not on the host's step
   allow-list or whose word does not match, before it runs anything.

No task carries the `always` tag, so a step run is the step's own tasks and nothing a
plain apply would repeat. The step ids are the closed list `migrate`, `identity` and
`provision`, the same list the gated pull holds; a unit test fails when they differ. The
calling playbook must include the role with `roles:` (a static import), or with
`include_role` and `tags: always`; a dynamic include with no tag runs nothing under a
named tag. `--tags never` would run every step in turn and stop at the second, so a
request names one step.

## Controls

Each is shown to fail except C20 (see its row): the exact edit is made, the test is
seen red, the edit is reverted, and the test is seen green. C3 (link), C17 (URL write)
and C19 are shown red by the unit tests only; the container scenario stays green for
those edits.

| Control                                                                                                                                                                                                                                       | Edit that must turn it red                                                                                        | Where it is shown                                                      |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| C1 a plain apply runs no step                                                                                                                                                                                                                 | drop the `never` tag of a step                                                                                    | unit test, `plain` section                                             |
| C2 the step id must equal the confirmation                                                                                                                                                                                                    | drop the comparison in `_guard.yml`                                                                               | `guard` section                                                        |
| C3 an input file is root's, group 1000, 0640, regular, not empty                                                                                                                                                                              | accept 0644, or accept a link                                                                                     | `inputs` section, unit test                                            |
| C4 the input directory is root:1000 0750, and a plain apply restores it                                                                                                                                                                       | set 0755 in `main.yml`                                                                                            | `plain` and `inputs` sections                                          |
| C5 the configuration directory is not open to others                                                                                                                                                                                          | drop its assertion                                                                                                | `plain` section                                                        |
| C6 the image is pinned by digest                                                                                                                                                                                                              | loosen `control_plane_db_image_pattern`                                                                           | `guard` section, unit test                                             |
| C7 the image carries what the step needs                                                                                                                                                                                                      | drop `_image.yml`                                                                                                 | `migrate_preconditions`, `provision_failures`                          |
| C8 the stack network must exist                                                                                                                                                                                                               | drop the network check                                                                                            | `migrate_preconditions`                                                |
| C9 a step ends clean or is refused                                                                                                                                                                                                            | drop the output assertion                                                                                         | `migrate_failures`, `provision_failures`, `identity_failures`          |
| C10 the marker is written after the effect and its checks                                                                                                                                                                                     | write it first                                                                                                    | `migrate_failures`, unit test                                          |
| C11 the credential URL file a step was given is removed on every exit (the migration login's delivered credential excepted, by the owner's ruling of 27 Nov 2026 that the delivery makes the login itself and keeps its credential root-only) | drop the `always` section                                                                                         | `inputs`, `migrate_failures`                                           |
| C12 a marker is keyed by what the step acts on                                                                                                                                                                                                | key `migrate` by a constant                                                                                       | `migrate`, `identity`                                                  |
| C13 each URL file holds its own login, and no file holds the provisioner's                                                                                                                                                                    | swap the two logins                                                                                               | `provision` section, unit test                                         |
| C14 a password must survive as one URL component                                                                                                                                                                                              | drop the shape check                                                                                              | `provision_refusals`                                                   |
| C15 provision does not rotate the passwords the applications hold                                                                                                                                                                             | drop the URL file comparison                                                                                      | `provision_refusals`                                                   |
| C16 no secret in a container's arguments or environment, and no added privilege                                                                                                                                                               | add `--privileged`, or a password in an `-e`                                                                      | `migrate`, `provision`, unit test                                      |
| C17 a task that handles a secret has `no_log`                                                                                                                                                                                                 | remove it                                                                                                         | `migrate_failures`, `provision_failures`, unit test                    |
| C18 the service account token is the sign-in service's, regular, 0600                                                                                                                                                                         | accept 0644, or a link                                                                                            | `identity_refusals`                                                    |
| C19 a working directory this run did not make is not removed                                                                                                                                                                                  | remove it unconditionally                                                                                         | `identity_refusals`                                                    |
| C20 a check-mode request starts no container and writes no marker                                                                                                                                                                             | not shown to fail: the container tasks are skipped in check mode                                                  | `check_mode` section (asserts the outcome only)                        |
| C21 the running server has loaded the delivered rules                                                                                                                                                                                         | drop the byte comparison, or the load-time comparison in `server_loaded_hba.sh`, or the ask                       | `provision_hba` section (not-reloaded case), unit test                 |
| C22 the delivered rules admit each of the seven portal logins                                                                                                                                                                                 | drop the per-login rule check in `_hba.yml`, or the migrator or prospect login from `control_plane_db_hba_logins` | `provision_hba` section, unit test                                     |
| C23 the rules are checked before any secret file is looked at or read                                                                                                                                                                         | move the import after the input check in `_provision.yml`                                                         | unit test (task order)                                                 |
| C24 migrate is given the migrator's URL file and never the administrator's                                                                                                                                                                    | put the administrator's mount or `PORTAL_ADMIN_URL_FILE` back into `_migrate.yml`                                 | `migrate` section (exact argument and environment list), unit test     |
| C25 the migrator's URL file is removed on every exit of migrate                                                                                                                                                                               | drop the `always` removal of `migrator-url` in `_migrate.yml`                                                     | `migrate_failures` section, unit test                                  |
| C26 the delivered login is never a superuser, and a superuser of its name is refused                                                                                                                                                          | drop `nosuperuser` from the role statement, or the refusal in `decide`                                            | unit tests, real-server test (`test_control_plane_db_login_server.py`) |
| C27 the delivered credential is root:root 0600, and is never mounted or put in an argument                                                                                                                                                    | set `0644` on the module task in `_deliver.yml`, or mount the file                                                | `delivery` section, unit test                                          |
| C28 no password or verifier in an argument, output or log                                                                                                                                                                                     | remove `no_log` from the module task, or put the password in an argument                                          | `delivery`, `delivery_failures` sections, unit test                    |
| C29 the delivery migrates only the image the control plane deploys, once per digest                                                                                                                                                           | drop the image equality from `when` in `main.yml`                                                                 | `delivery_holds` section, unit test                                    |
| C30 the delivery runs before the deploy wrapper                                                                                                                                                                                               | move `control_plane_db` after `control_plane` in `playbooks/ops1.yml`                                             | unit test (playbook order)                                             |
| C31 a plan changes neither the server nor the disk                                                                                                                                                                                            | make the module apply in check mode                                                                               | `delivery_holds` section, unit test                                    |
| C32 the staged copy of the credential is removed on every exit of the delivery                                                                                                                                                                | drop the `always` section in `_deliver.yml`                                                                       | `delivery_failures` section, unit test                                 |
| C33 a database that is stopped, or not on the delivered rules, is not touched                                                                                                                                                                 | drop the container look or the rules check in `_deliver.yml`                                                      | `delivery_holds` section, unit test                                    |
| C34 a plain apply before the `control_plane` role has made the directory refuses by name and migrates nothing                                                                                                                                 | drop the directory refusal at the top of the block in `_deliver.yml`                                              | `plain` section, unit test                                             |
| C35 the administrator's SQL in the login's database resolves names in the catalogs first, so an object the login plants cannot make it a superuser                                                                                            | drop the `PGOPTIONS` search path from `CONTAINER_SHELL`                                                           | unit test, real-server test                                            |
| C36 an existing login of the name that is a member of another role is refused, never altered                                                                                                                                                  | drop the membership refusal in `decide`                                                                           | unit tests, real-server test                                           |
| C37 a pin of `control_plane_app_image` that differs from the migration image refuses before the stack moves                                                                                                                                   | drop the mismatch assert at the top of `main.yml`'s delivery                                                      | `delivery` of another image section, unit test                         |
| C38 the principals the manifest names are added before the migration, once per digest, and only by an image that carries the mode                                                                                                             | move `_principals.yml` after the migrate import in `_deliver.yml`, or drop its image-mode check                   | `delivery_principals` section, unit test                               |
| C39 the administrator's URL is on the program's standard input and in no file, argument, environment variable or variable                                                                                                                     | give the program an admin-URL file or put the URL in an `-e`                                                      | `delivery_principals` section, unit tests (task and module)            |
| C40 a principals run that does not end clean stops the apply before the migration and leaves no staged copy and no marker                                                                                                                     | drop the exit and line assertion after the run                                                                    | `delivery_principals` section, unit test                               |
| C41 a login the server has is never given a password, a credential file or a mount by the principals step; one it lacks gets a kept credential, root-only, made once and never regenerated                                                    | ask no question first and make the file for every login, or regenerate a file that exists                         | `delivery_principals` section, unit tests (module and task)            |
| C42 the passwords staged for the program are removed on every way out, and are not at the names a full provision reads                                                                                                                        | drop the removal from the `always` of `_deliver.yml`, or stage at `provisioner-password`                          | `delivery_principals` section, unit test                               |
| C43 the delivered login is NOINHERIT, as the program's manifest (M01) requires, and one left with the default is altered                                                                                                                      | drop `noinherit` from the role statement, or `inherit` from `attributes_are_right`                                | unit tests, real-server test                                           |

## What the owner does

The role never creates a secret and never fetches one. The owner places each input on
the host as root, by standard input, so that no value appears in an argument or in a
shell history. Placeholders are in capitals; the real values come from the owner's
password manager.

0. Nothing, for a changed `pg_hba.conf`. The `control_plane` role delivers the file into the
   `postgres/` directory that the `db` container mounts, and reloads the server after every
   deploy (`SELECT pg_reload_conf()`, which drops no connection). `provision` still refuses
   by name until the running file equals the delivered one and the server has reloaded since
   it was delivered, and the refusal tells the owner to ask for the `control_plane` apply. The first apply after the directory mount shipped
   recreates the `db` container once, on the new mount, with its volume kept.

1. Place the administrator URL before `provision` (only `provision` reads it now). It is
   a connection URL for the database administrator,
   `postgres://postgres:ADMIN_PASSWORD@db:5432/postgres`:

   ```text
   read -rs ADMIN_URL; printf '%s\n' "$ADMIN_URL" | ssh OPS_HOST_ALIAS 'install -m 0640 -o root -g 1000 /dev/stdin /etc/branchleft/control-plane/provision/admin-url'; unset ADMIN_URL
   ```

   After the step ran, `ls /etc/branchleft/control-plane/provision` shows no `admin-url`.

2. Place the four login passwords before `provision`, each 24 or more of letters,
   digits, dot, underscore, tilde and hyphen, and each different. For each of
   `tenant-password`, `owner-password`, `provisioner-password` and `migrator-password`:

   ```text
   read -rs LOGIN_PASSWORD; printf '%s\n' "$LOGIN_PASSWORD" | ssh OPS_HOST_ALIAS 'install -m 0640 -o root -g 1000 /dev/stdin /etc/branchleft/control-plane/provision/PASSWORD_FILE_NAME'; unset LOGIN_PASSWORD
   ```

   Save each password in the password manager before the request: the role removes the
   files once `provision` is recorded, and the connection URL files are the only copy
   left on the host. A failed `provision` keeps them for the retry.

3. Nothing, for a delivery: the delivery makes the migration login and its credential itself. Only
   a `migrate` the owner requests by hand needs this step: place the migrator URL before **each** such
   request. It is the migration login's
   connection URL, with the password from step 2 (the same value, saved in the password
   manager), `postgres://portal_migrator_login:MIGRATOR_PASSWORD@db:5432/portal`. The program
   refuses a URL that names another login. The step removes the file on every exit, so a
   second `migrate` needs a second placement:

   ```text
   read -rs MIGRATOR_URL; printf '%s\n' "$MIGRATOR_URL" | ssh OPS_HOST_ALIAS 'install -m 0640 -o root -g 1000 /dev/stdin /etc/branchleft/control-plane/provision/migrator-url'; unset MIGRATOR_URL
   ```

   After the step ran, `ls /etc/branchleft/control-plane/provision` shows no `migrator-url`.

4. For `identity`, the sign-in service has already written its service account token.
   If it has not, the role refuses by name and does not create one.

5. Ask for the step through the gated pull (below). The owner does not run Ansible by
   hand.

A control-plane database already provisioned under `postgres` (before the migration login
existed) is not repaired by the role or by the program: both refuse it by name. Converting it
(`REASSIGN OWNED`, `ALTER DATABASE ... OWNER`, the grants) is a hand step through the owner's
gate. Do not bump `control_plane_db_apps_image` to an image that carries the migration login
until this role and the delivered `pg_hba.conf` are live, or `migrate` refuses.

A connection URL file already on a host that has no `provision` marker (a rebuilt host)
stops `provision` unless it holds the URL the placed passwords make; the owner decides
how to proceed, because a provision gives each login a new stored password.

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md`
describes:

```text
.venv/bin/python -m unittest discover -s ansible/roles/control_plane_db/tests/unit -p 'test_*.py'
.venv/bin/python ansible/harness/run_harness.py ansible/roles/control_plane_db
```

The second needs Docker. The scenario runs one container, replaces `docker` in it with
a stand-in (`molecule/default/files/fake_docker.py`) that records each call with the
state of each file it mounts and answers as the image's programs do, and then asserts
the outcome in sections (`verify.yml`; `verify_sections` runs one). The throwaway
secrets are made from the run id; the verify play looks for them, plain and as base64,
in the output of every request and in the log of the whole run.

## How it is delivered

Only through the gated pull. A plain apply of the host's playbook delivers the input
directory. A step is requested with the commit, the step id and the step's word, over the
step key, and the pull runs the playbook with `--tags control_plane_db_<id> -e
control_plane_db_step=<id>`. The host's step allow-list names the id, this role's tag and
the word. For ops1 the role is in the host's playbook (right before `control_plane`, so the delivery's migration runs
before the deploy wrapper moves the stack onto the image), on the host's role list, and the allow-list is in `owner_vars/ops1.yml`. The applications image
digest is an owner value in `owner_vars/ops1.yml`; the identity step refuses by name
while `control_plane_db_identity_hostnames` is unset. The one-time host steps a step request needs
are in the pull_trigger README, "Step requests".

## How to change it safely

1. A new step is a new id in `pull_trigger`'s closed list, the spec's choices, this
   role's `control_plane_db_step_ids`, a new `_<id>.yml` and a new tagged import. A unit
   test fails if the lists differ.
2. Keep the order inside a step: guard, preconditions, effect, output checks, marker.
   Keep the `always` removal around everything that reads an input.
3. A changed effect needs a new marker key, because a marker says a step ran, not what
   it did.
4. Never turn `no_log` off on a real host to see why a step failed. A failed step shows
   the program's own refusal lines; read the container's output on a lab host with
   throwaway values.
5. Extend `verify.yml` and the unit tests with the change, and show the new control red.

## Named limits

- **The Docker calls are not exercised against Docker.** The stand-in proves the
  arguments, the mounts and the order. The first live run through the gated pull is the
  proof that the image's programs accept them.
- **The program's refusal lines are shown.** A failed step prints the lines the program
  prints that begin with its refusal words, cut to 200 characters. The program redacts
  what it prints; the role relies on that and withholds every other line.
- **The manifest check replaces a by-hand comparison.** The earlier hand procedure
  compared each role's identifier and stored password verifier before and after a
  migration. The image's `--migrate-only` mode creates no role and sets no password, and
  refuses a server that differs from its manifest; the role carries no SQL to show the
  identifiers unchanged.
- **The access-rule check reads the rules, it does not connect.** It proves the running
  container holds the delivered file and that the file has an accepting rule for each portal
  login. It does not evaluate rule order; that the file admits exactly the right pairs is
  shown by `hetzner/provision/test_control_plane_hba_server.py`, against a real server, on
  the repository's copy of the file. A check-mode request skips the comparison with the
  container, because a command is skipped in check mode.
- **The container is named by Compose's convention.** The check reads `control-plane-db-1`;
  a unit test pins the name to the compose file's project and service. A renamed container
  stops `provision` with the refusal, never lets it through.
- **The sign-in service's login is the vendor's.** It runs its own setup migrations as itself
  on its own database, so it holds DDL there. What bounds it is `pg_hba.conf` (its own
  database only). Its role attributes are the vendor's `init` phase's doing and are not
  checked by a CI test (the vendor image is heavy); the owner can read them with
  `\du zitadel` on the host.
- **The boundary is shown on the file and on Postgres' defaults, on a stand-in login.**
  `hetzner/provision/test_control_plane_hba_server.py` shows the file admits the migration
  login to `portal` only, and that a login made with Postgres' defaults and owning a database
  is refused the superuser-only actions. It cannot run the applications image's program, so that
  the program creates the real login with the manifest's attributes (not a superuser, no
  BYPASSRLS) and refuses a server that differs is the Ghost platform repository's test, cited and
  not copied.
- **The administrator's rule is not narrowed.** `pg_hba.conf` still admits the administrator to
  `postgres`, `zitadel` and `portal` over the stack network, because the sign-in service's
  first-start initialisation and the full `provision` use it. The sign-in service's own login is
  the vendor's and is out of scope.
- **`migrate` does not read the running access rules.** Only `provision` runs the access-rule
  check. A `migrate` against a database not yet reloaded on the delivered file is refused by
  the server (the migration login has no rule in the running file) and shows the program's
  refusal lines; the `control_plane` apply that delivers the file reloads the server, so
  this happens only before that apply has run (step 0).
- **The delivery leaves a standing credential of the schema's owner on the host.** `migrator-database-url`,
  root:root 0600. The owner chose this on 27 Nov 2026 over a hand step, so the rule of C11 that no standing
  file holds a step's credential does not apply to this login. A host's root can read it; the login owns the `portal`
  schema, is not a superuser, and is admitted to `portal` only by `pg_hba.conf`.
- **Applied migrations cannot be rolled back.** The delivery runs them before the stack is moved onto the
  image, once per digest. A migration that fails stops the apply and leaves no marker, and the next apply runs it
  again.
- **The delivery cannot run on a database that was never provisioned.** The principals step adds principals to a
  database that is already initialised (and whose migration login exists, since its password is the one the run is
  given); a database that is absent or created empty stops by name, and the first full `provision` stays a step.
- **The logins the principals step creates are not smoke-tested.** No one holds their passwords, so the program
  cannot connect as them; their grants are checked against the manifest, and the other-database refusal is probed
  with the password the run made.
- **A database not yet on the delivered access rules stops the apply.** The `control_plane` role runs after
  this one and delivers them, so while the rules are stale this role refuses before the stack moves, and the
  refusal names the route that exists: a PR removing `control_plane_app_image` from `owner_vars/ops1.yml`.
  Owner's ruling on PR 1148 (High): a new image must never start on the old schema.
- **A pin that differs from the migration image refuses before the stack moves.** `main.yml` asserts that
  `control_plane_app_image` equals `control_plane_db_apps_image` on a plain apply that names an image.
- **The scenario's database is a stand-in.** The module's SQL, SCRAM login, handover and idempotence are shown
  against a real PostgreSQL by `tests/unit/test_control_plane_db_login_server.py` (it needs Docker and fails
  without it), and the scenario shows the role's order, files, flags and refusals against the stand-in.
- **The marker is host-local and is not a lock.** A rebuilt host has none; two requests
  at once could both run. The gated pull serialises requests.
- **A marker says a step ran, not what it did.** After an outside change to the identity
  service, an unchanged configuration is skipped; the reconciler's own `unchanged`
  report is the second line when it is asked again under a new configuration.
- **A leftover `admin-url` or `migrator-url` stays until the next request.** A plain apply
  does not remove a file the owner placed for a request that has not come yet.
- **A tenant's identity must not be committed here.** The tenant list is an input,
  empty by default; a non-empty list needs a source the owner chooses.
- **`control_plane_db_step` set in an inventory defeats the second key.** It is meant
  for the command line.
- **The input directory is checked for owner, group and mode, not for who is in the
  group.** Group 1000 is the image's user; no other member is expected, and the role
  does not look.
- **A check-mode request shows the checks and none of the effect.** A container run is
  skipped in check mode, and the gated pull refuses a step in check mode anyway.

## The provisioning API's login (on while its switch is true)

`control_plane_db_api_enabled` (vars/main.yml, `true`) is the switch for the provisioning API's own login,
`portal_provisioning_api_login`. It is separate from the controller's, and `control_plane` reads it with
`default(false)`. On, the delivery's principals step keeps one more login the same way it keeps the others:
absent from the server, it is given a password the delivery makes, staged for the portal image's
`--add-principals` (`PORTAL_PROVISIONING_API_PASSWORD_FILE`); the image creates it as a member of
`portal_provisioning_api` (SELECT only, no write) and of nothing else. The credential is a bare password, `provisioning-api-password`, owned by
the image's user and mode 0400, because the service mounts it as a secret and refuses a password file another
user owns or can read. Only the `provisioning` service mounts it. The module never prints the password, and its
step is `no_log`.

To switch it off: set `control_plane_db_api_enabled: false` in `vars/main.yml` in a reviewed change, then apply. The
switch is read on every plain apply, so it also works on a host whose migration is already done: with the switch off,
the principals step makes neither the login nor its password file, and the migration is not run again. The portal image the stack runs must
name the login (`portal_provisioning_api_login`); an image that does not is refused by name before any file is made.
With the switch on and the password file absent, a login the database already has is given a new password and the
file (`reissue_without_file`), because no one holds its old one. A login missing on the server after the step is
refused by name, and the password file the run made is taken off the host.

Two limits. A plan on a host whose migration is done does not mention the login it would make. And if the file
is lost while the service runs, the next apply makes a new password, but the running service keeps the old one
and refuses calls until the `provisioning` container is made anew. Restarting the stack's unit does not do that: its
settings have not changed, so Compose leaves the container alone. The next image pin does it, or the switch turned off,
applied, turned on and applied again.

## The provisioning controller's login (kept while its switch is on)

`control_plane_db_controller_enabled` (vars/main.yml, `true`) is the one switch for the controller's reach
into the portal database. It is read by three roles in this order on ops1: this one, `control_plane`, then
`provisioning_controller_host`; the later two read this name with `default(false)` and define no switch of
their own. Off, none of the three renders a byte of what follows.

On, the delivery's principals step keeps one more login, `portal_controller_login`, like the others it keeps:
absent from the server, it is given a password the delivery makes, staged for the portal image's
`--add-principals` (`PORTAL_CONTROLLER_PASSWORD_FILE`); the image creates it as a member of `portal_controller`
and grants nothing this role adds. Its credential is a bare password (`credential_format: password`, one line,
root:root 0600, `controller-password` in the configuration directory), because the controller reads a password
and not a URL. The controller's unit hands its account a private copy for each run (systemd `LoadCredential`);
the account never reads the file itself. A login that exists with no such file is given a new password and the
file (`reissue_without_file`), as the prospect login is.

With the switch on and the file absent, a plain apply runs the principals step even when the image is already
migrated, without migrating again. The image must name the login, the server must hold it afterwards, and a
failed run takes off the file it made. A plan makes nothing, so `provisioning_controller_host` lets a plan pass
while the file is due and refuses an apply that ends without it.

The controller reaches the database over a Unix socket in a directory only its own group can open
(`control_plane`'s README, "The controller's socket"), not over the network.

Before switching on: the portal image the stack runs must be one that carries the controller's tables and
whose manifest names the login (else the login is not created), and the controller bundle must be one that
accepts `tls: "off"` for a socket directory.

## The look login

On every plain apply the role makes `look`, the read-only login the host look's portal database check
connects as (`library/control_plane_db_look_login.py`). It is a LOGIN role with a SCRAM-SHA-256 password,
not a superuser, with SELECT on the migration table and the USAGE its schema needs, and no write privilege.
The module refuses a login it did not make that holds more: a superuser, a create role or database right,
a membership, any other table privilege, or any database or schema write.

The password is made on the host once and kept in `/etc/branchleft/control-plane/look-password` (root, 0600).
The same password is written as a PostgreSQL password file, `*:*:portal:look:<password>`, to
`/opt/branchleft/control-plane/look/pgpass` (owned by uid 70, the postgres user of the pinned image, mode 0600).
The compose file mounts that directory read-only at `/run/look` in the database container. No secret is in an
argument, an environment value or an output: the check names the file with PGPASSFILE.

The server part needs the database container running. When it is not, the module names that and makes the
files only; the next apply makes the login. The local socket admits `look` with scram-sha-256 on the portal
database alone (`hetzner/control-plane/stack/postgres/pg_hba.conf`). The stack test pins that rule.

### The revoke: the portal's migration check must not meet the grants

The look login holds three direct grants: CONNECT on the
portal database, USAGE on the drizzle schema and SELECT on the migration table. The portal's image does not
name `look`, so `tasks/_look_revoke.yml` takes those three away before the delivery's principals mode and
migration and before the guarded `migrate` and `provision` steps, whatever the flag says. A plain apply's look
login task grants them again afterwards. After a guarded step, or a run that stopped, the login has no grant
and the host look's database check fails until the next plain apply. While
`control_plane_db_look_enabled` is false, `library/control_plane_db_look_revoke.py` removes exactly those three,
and only those that are present, on every plain apply (`tasks/main.yml`). The portal's migration
check refuses an unknown login that holds any grant, so without this the next portal image would stop at its
migration. The module reads direct grants from the catalogue's access lists, so PUBLIC's default CONNECT is
never touched. It never drops the login. It does nothing when the login or the portal database is absent or
the server is not running, and check mode reports what it would revoke and changes nothing. With the flag on,
the task in `tasks/main.yml` does not run.
