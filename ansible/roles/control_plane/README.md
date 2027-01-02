# control_plane

This role puts the control-plane Compose stack on a host and brings it up in
the order a person would follow by hand: the host configuration directories,
the environment file and the master key (each written once), the stack's
files, the database, the one-off init phase of the sign-in service, the sign-in
service, the stack's unit, the deploy wrapper, and the DOCKER-USER isolation
policy. On a host where the stack already runs it starts nothing itself and
leaves the containers to the unit (see "A host where the stack already runs").
It is the second service role built on the monitoring stack's shape
(`ansible/roles/monitoring_stack`), and the differences from that role are
listed below.

This README follows the order the standard sets for a role README (ANS-14).

## What the role does, and what it does not

It does these, in order:

0. Settles its inputs before it writes anything (see "Inputs"): a secret file
   that holds no value needs its content given, and an image is read from the
   running stack when none is given. A missing input that is needed stops the run
   here, with nothing written.
1. Creates three directories: `/etc/branchleft`, `/etc/branchleft/control-plane`
   and the sign-in service's state directory. Their owners and modes are in
   `vars/main.yml`.
2. Writes `/etc/branchleft/control-plane.env` and the sign-in service's master
   key, each only while the file is absent or empty. The content comes from the
   inputs `control_plane_env_content` and `control_plane_masterkey`, both secrets
   supplied at run time, and needed only for a file that holds no value. A file
   that holds a value is never replaced, and its input is then never read. How the
   file is written without a window of wider access is under "Writing a secret
   without an exposure window" below. On every run it also sets the owner, group
   and mode of both files back to the values in `control_plane_secret_files`
   (`vars/main.yml`), so a file widened by hand is corrected. It never changes
   the content of either file.
3. Makes the `placement` and `postgres` subdirectories of `/opt/branchleft/control-plane`, then copies
   `compose.yml`, `compose.init.yml`, `placement/estate.json` and `postgres/pg_hba.conf` from
   `hetzner/control-plane/stack/` into `/opt/branchleft/control-plane`, as
   `root:root` mode `0644` in `0755` directories. The database's access rules sit alone
   in `postgres/` because the compose file mounts that directory (not the single file)
   into the `db` container. The placement settings are mounted into the console the same way; see
   "The placement settings" below.
   3a. Writes `/opt/branchleft/control-plane/.env`, the file Compose reads for the
   `${VAR:-}` references in `compose.yml`, from the one switch
   `control_plane_provisioning_enabled`: five lines that turn the provisioning API on and point the
   portal and the console at it, or one line that keeps it at scale 0. It holds no secret. See
   "The provisioning API" below.
4. Only where the stack is not yet deployed: starts the database alone and
   waits until it is healthy.
5. Only where the stack is not yet deployed: runs the sign-in service's init
   phase once, when the stamp file `/etc/branchleft/control-plane/zitadel-init.done`
   is absent, and then writes the stamp. The init phase is the only place the
   database administrator's credential is used.
6. Only where the stack is not yet deployed: starts the sign-in service alone and
   waits until it is healthy.
7. Enables `branchleft-compose@control-plane.service`, runs the deploy wrapper
   with the pinned image, and fails if the unit is not `active` afterwards.
   Then, on every apply, reloads the database (`files/reload_hba.sh`, run in the `db`
   container) so the delivered `pg_hba.conf` is the one in force, and removes the old
   `/opt/branchleft/control-plane/pg_hba.conf`. See "How a changed pg_hba.conf reaches the
   running database".
8. Installs the DOCKER-USER isolation reconciler (a Python program) and its unit byte for
   byte, through links in `files/` to the `deploy_tooling` role's own copies (the one home
   of each), enables the unit, and restarts it only when the reconciler or the unit changed.
9. Where `control_plane_identity_enabled` is set, runs the identity reconciler once the stack is up
   (`tasks/_identity.yml`; see "The identity reconciler"). Off by default.
10. Puts the mail sink reader on the host (see "The mail sink reader"): a group and an account at
    fixed ids, the sink directory, the journey token's group, and a static unit file. It starts the
    reader when its token file exists, and otherwise holds it stopped and disabled. These tasks come
    after step 8, because the reader publishes a port that the isolation policy refuses to every
    source but the edge.
11. Puts the demo lifecycle worker on the host (see "The demo lifecycle worker"): an account at a
    fixed id, its configuration and state directories, its environment file and estate file from
    three public inputs, a second copy of the two secrets it reads, owned by its own uid, and a
    service and a timer as static files. It starts the timer only when the three inputs are set and
    every file one pass reads is there; otherwise it holds it stopped and disabled. These tasks come
    after the reader's.

The role never removes a volume, an environment file, a master key or a container, and
removes one file only: the access rules at their old place, once the stack runs on the
new one. The sign-in service's data lives in a Docker volume, and `docker compose down -v`
is not run by any task (a unit test fails on `down`, `rm`, `-v`, `--volumes` and
`--force-recreate` in any command of the role).

### The placement settings

`placement/estate.json` tells the owner console where an approved customer's site goes: the hosts
that take sites, in the order they are filled, how many sites one host may hold (our own test site
counts), the media bucket, and the image a new site starts on. It holds no secret. The console
refuses to start on a file it cannot accept, so the stack test holds the file to the console's rules.

`perHostLimit` is a first guess, not a measurement: 3 sites at 640 MB each is 1,920 MB of limits on a
4 GB server, which leaves room for the system and the health routers. Set it again from what the first
site really uses, and when a site gains another container. One pull request changes it, as below.

To change it, edit the file and the checksum `CONSOLE_PLACEMENT_SHA256` in `compose.yml` together; the
stack test prints the right value. The console reads the file only at start, and Compose recreates a
service only when its configuration changed, so the checksum is what makes a change take effect.

### How a changed pg_hba.conf reaches the running database

A merged change to `postgres/pg_hba.conf` takes effect on the next gated apply, with no
hand step:

1. The role copies the file into `/opt/branchleft/control-plane/postgres/`. Ansible
   replaces a file by rename, which gives it a new inode. The `db` container mounts the
   directory, so it sees the new file at once. (A single-file bind mount keeps the old
   inode on a Linux engine and would never see it. That was the previous shape, and why a
   hand recreate of the container was needed.)
2. The deploy wrapper restarts the stack's unit. Compose recreates a service only when its
   configuration changed, so on a steady state it recreates nothing.
3. `files/reload_hba.sh` runs in the container as `docker exec -i ... sh -s`. It refuses a
   file that does not parse (`pg_hba_file_rules`, any row with an `error`), sends
   `SELECT pg_reload_conf()`, waits until `pg_conf_load_time()` has moved, and checks the
   file once more. A reload drops no connection and restarts nothing. The administrator's
   password is read from the container's own environment, so the role holds no secret and
   no value is in an argument. A file that does not parse fails the apply and the server
   keeps the rules it holds.
4. The copy of the file and the steps after it (the bring-up, the deploy wrapper, the unit
   check and the reload) form one block. The copy is made with Ansible's own backup, which
   keeps the file it replaces, beside it in `postgres/`, only when the new file differs. If
   any step of the block fails, the rescue copies that file back, reloads the database on
   it, removes the kept copy and then fails the apply with `control_plane[delivery-undone]`. So
   the file on disk is the one the server holds, and the next start of the database reads a
   file that loads. When the block goes through, its last task removes the kept copy. A run
   that changes nothing makes no kept copy, so a second apply of one commit reports zero
   changes. A first deploy has no file to keep: nothing is put back there, and the apply
   still fails.

   The compose files, the placement settings and the interpolation file (`.env`) are kept the
   same way, each beside the file it replaces, and the block removes those copies as its last task. The rescue puts
   them back first, then clears the stack unit's failed state and start limit and starts the
   unit on them, with `failed_when: false`, and the refusal says whether the start was
   accepted. Why: the deploy wrapper restores only the image pin when a start fails. On 8 Dec
   the new compose file named a secret file that was not on the host, the start failed, the
   previous pin went back, and the previous image failed to start on the new compose file too:
   the console answered 502 for about four hours (8 Dec 2026). Only a start that did not go
   through is undone (`control_plane_stack_start_failed`: the wrapper did not exit 0, or did
   not run). If the wrapper exited clean and a later step fails (the rules' reload, the unit
   check), the stack is up on the delivered files and the new pin: the run ends red, the kept
   copies are removed, and the running stack and its files are left alone. The results the
   rescue reads are reset at the start of the run, because a registered result outlives a run of
   the role for the rest of the play.

The reload runs on every apply, not only when the file changed, so a run interrupted after
the copy is finished by the next one. A run killed inside the block never reaches the rescue:
its kept copy stays in `postgres/` (the server reads only `pg_hba.conf`, so it does no harm)
and the delivered file stays on disk. The next run copies again; if the file is by then the
same, no new copy is made and the reload decides, as it did before the block.

### A sign-in service version change: a database copy first

When the pin of the `zitadel` service in `compose.yml` changes on a host where the stack is
deployed, the role takes a copy of the databases and proves it before it delivers any stack file.
The step is `tasks/_version_copy.yml`, included just before "Deliver the stack's compose files".

- **When.** Only where the stack is deployed (its portal container exists), a sign-in container
  exists, and the digest that container was created from differs from the digest the compose file
  about to be delivered pins. Only digests are compared, as the portal's drift check does. A running
  image with no digest, or a pin that cannot be read, counts as different. The digests agree: nothing
  runs and nothing is reported as changed, so a second apply of one commit changes nothing. A new host
  has no stack to copy and is never refused for it.
- **In a plan.** No copy runs. One line says that a copy will be taken and proven before the sign-in
  service moves from one digest to the other.
- **How.** The role starts `branchleft-control-plane-backup.service` once, the nightly unit, and waits
  for it. That runs the program's `run`: take both databases under the deploy lock, prove the copy by
  restoring it into a throwaway server, seal it, ship it, and prune. The unit's umask, its two-hour
  limit and its failure hook all apply, so a failed copy raises the same alert as a failed night. The
  program's output goes to the unit's journal, not the job log; the job log shows the unit's exit
  status, the digests and the stamp.
- **Accepted only with a proof.** The apply goes on only when the unit exits 0 and a `<stamp>.proven`
  mark, written by this run's restore, is newer than the moment this task began (the host's clock). A
  unit that reports success with no new proof stops the apply.
- **Where it goes.** On the host, `/var/backups/branchleft/control-plane/<stamp>/` with its proof mark
  beside it (`<stamp>.proven`), root only. The encrypted copy goes to backup copy 1 at
  `state/ops1-control-plane/generations/<stamp>/`.
- **How long it is kept.** On the host, the newest seven proven copies, which is about seven nights.
  The encrypted copy at backup copy 1 expires after 10 days under the bucket's lifecycle.
- **When it fails.** The apply stops before anything is delivered, and says so. `control_plane[version-copy-missing]`
  is a deployed host without the backup unit or its program (apply `control_plane_backup` to that host
  first). `control_plane[version-copy-failed]` names the unit's exit status. `control_plane[version-copy-unproven]`
  is a success with no new proof. In each case the stack still runs the version it ran.
- **Why the stop is the unit's, and when a nightly run is already going.** A start of a oneshot unit
  either waits for the run in progress or returns at once; the proof check decides which happened. A
  proof finished after this task began still holds the database as the running version left it,
  because nothing below has changed the stack yet.

**The lock.** The program takes `/etc/branchleft/control-plane.deploy.lock` without waiting. Nothing in
an apply holds that lock when the copy starts: the pull trigger takes its own host lock, not this one, and
the deploy wrapper takes it only inside its own run, which comes later. A deploy already running (or a
nightly take in progress) makes the copy refuse at once, and the apply stops there.

**The time limit.** The pull trigger stops a playbook run after `pull_trigger_timeout_seconds` (3600 by
default). The unit allows two hours. A copy that runs past an hour is cut by the apply's limit, and the
apply stops with nothing delivered. How long a copy takes on `ops1` is not measured.

**A held start, and the switch.** Once the wrapper has started the new version, a start that did not go
through is handled by `tasks/_version_undo.yml`, included first in the delivery block's rescue. The rescue
used to put the previous compose files back and start the unit on them at once. That starts the previous
version on a database the new version may already have changed. The previous version is started that way only
for a version change ghost-platform's rehearsal (pull request 1689) has run, and in which the previous version
ran correctly on the changed database. The rehearsal has shown this for the change from 4.19.4 to 4.23.2, after 4.23.2 had started and finished its
changes. It did not stop 4.23.2 part of the way through them, so the run's last message says the database may have
been changed, and names the copy and the restore.
For any other change, when the new version's start may have reached the database, the role stops the sign-in
container by name, leaves it down, keeps the database up, and ends the run red with
`control_plane[version-start-failed]`. The sign-in container is stopped with `docker stop` because the
compose unit has no `ExecStop`, so `systemctl stop` would stop nothing. The switch that changes this is
`control_plane_previous_version_proven_on_changed_database` in `vars/main.yml`. It is true only while the
compose file pins the digest in `control_plane_rehearsed_sign_in_digest`, so a later pin turns it off without an
edit. Change that digest only after the rehearsal has said yes for the new version.

Three states are told apart from the containers that exist after the start. **Started:** a sign-in container
whose start time is at or after the copy began. **Never started:** no such container, or none started since,
which is the case when the image could not be pulled; the database was not touched and the present undo runs.
**Unknown:** a listing or an inspection that failed, or a container with no row; held, as a start that may
have started. A container created by an earlier run and no longer present is not seen (named limit below).

**The deploy wrapper's own rollback cannot start the previous sign-in version.** `deploy()` in
`hetzner/provision/branchleft_deploy.py` puts back the portal's image pin and restarts the unit when the
new portal image is not up. The sign-in service's version is a literal line in `compose.yml`, which the
wrapper never writes, so that restart runs the version just delivered. A unit test holds the line literal.
If only the portal failed and the wrapper's restart went through, the new sign-in version may be up and
healthy when this role stops it: the role cannot tell the two cases apart. A stop then costs sign-ins until someone looks, and no data.

**What pages.** A held start leaves the sign-in service down. The existing alert `BlackboxProbeFailed`
(critical, five minutes, `hetzner/monitoring/render.ts`) probes `https://id.publicpress.co.uk/.well-known/openid-configuration`
from edge1 and fires when the probe fails. A stopped sign-in service should fail that probe. This is expected,
not measured.

### Going back after a version change

Going back needs the previous pin and the database restored from the copy taken before the change. The
owner does the restore, because it needs a root session on the host. The steps are in the private runbook,
and the rehearsal in ghost-platform (pull request 1689) runs the same ones.

**The version hold.** `control_plane_version_hold_marker` (`/var/lib/branchleft/control-plane/version-hold`) lists, one
digest per line, versions that must not start on the changed database. The role writes the running version into it
immediately before the compose files are delivered, once the copy is proven, and keeps every line already there. While
the list holds the pin now in the compose file, the apply stops before anything is delivered. A newer pin, or the same
new pin again, is allowed, so a fix forward needs no restore. A marker that exists but holds no readable digest refuses
every pin. A failure after the write and before the start keeps the list: the new compose file may already be on disk.
When the new version's container is seen never to have started, the rescue first puts the earlier compose files back,
then the list goes back to exactly what it was before the run, or is removed if there was none. It is cleared once the
new version has started healthy. An unknown state keeps it. The private runbook clears this hold.
The switch does not lift it: a list on the host was written by a change nobody has rehearsed, whatever is pinned now.

**The first apply after the directory mount ships** is the one that recreates the `db`
container: the compose file's mount line changed, so Compose recreates it once, on the new
mount, with its `db-data` volume untouched. Every apply after that only reloads. Compose may
recreate the services that depend on the database (the sign-in service, the portal and the
console) in the same step.

The owner's ruling is that no service is down for more than 10 seconds. That window is
not measured: nothing in the role, the Molecule scenario or CI starts the stack (the test
host has no Docker daemon), so no figure exists, and the role does not hold the apply to
10 seconds. What the stack itself shows is the least time Compose's own gate takes. Docker
runs a service's first health probe one interval after it starts, and each dependant starts
only once the service it waits on is healthy, so the gate cannot clear sooner than:

- gate floor db: 10 seconds, the database's first probe;
- gate floor zitadel: 25 seconds, the sign-in service starting after a healthy database
  and passing its own first probe;
- gate floor apps: 55 seconds, the portal and the console starting after a healthy
  sign-in service and passing theirs.

These are the gate's times, not downtime: a service answers requests before its first probe.
They show that the gate is no evidence of a 10-second window, and that a recreate of the
sign-in service, the portal and the console is not shown to fit in one. Until the first apply
is measured on the host, the apply is not claimed to meet the ruling. The measure is the
container events of the stack over the apply (`docker events --since START --until END
--filter label=com.docker.compose.project=control-plane`): the `die` of each old container to
the `start` of its replacement is that service's window. If a window is over 10 seconds, the
change is delivered another way (a database-only recreate first, so Compose finds the
dependants unchanged), and this section records the figure measured.

### The provisioning API

`compose.yml` carries a fifth service, `provisioning` (services/provisioning-controller in
ghost-platform, the contract the portal's Ask and the console's Approve call), at scale 0. It
publishes nothing; the portal and the console reach it as `http://provisioning:8095` on the stack's
own network. It is switched on by one input, `control_plane_provisioning_enabled`, which the owner
sets in `owner_vars/ops1.yml` in the same change that pins the applications image carrying the
service (`control_plane_app_image`). Until then the stack runs as before and an image without the
service is never asked to start it.

- **Off (the default).** The role writes `.env` with `PROVISIONING_SCALE=0`. The portal and the
  console read empty provisioning variables and show no demo, request or approval screen.
- **On.** Before it writes anything the role refuses, naming the input and never a value, unless
  `control_plane_app_image` was given (`control_plane[provisioning-image-missing]`): the image the
  stack runs may predate the service. It then makes the owner credential and the estate tenant key on the host when their
  files are absent or empty, and never rewrites a file that holds a value: the owner's (`.../owner/credential`, one
  value) and the estate tenant key (`.../tenant/key`, one value). Each value is `openssl rand -hex 32`
  (64 lower-case hex characters, the length the API's start-up check requires), generated with
  `no_log` and printed nowhere. Nobody types, places or holds either value, so there is no Proton Pass
  entry for them; the credential register records them as made by the apply. A tenant's credential is
  not stored anywhere: the portal and the API each work it out as `HMAC-SHA256(key, tenant uuid)`
  (lower-case hex), so a tenant added later needs no file line, no restart and no apply. Each run sets
  the two files' owner, group and mode (`root:1000 0440`) and nothing else about them, and removes the
  per-tenant `.../tenant/credentials` file an earlier version made, which no image now reads. A
  second apply changes nothing for them. Rotating the key is deleting the file and applying again (the
  stack restarts in the same apply); every tenant's credential changes with it. The image that reads the key
  (the ghost-platform change that computes tenant credentials from the key) must be the pinned one in the same delivery: an image
  without it reads neither the key nor the removed file. The role then delivers the register of demos
  and the seed of the test tenant from `files/provisioning/` (`root:root 0644`), and writes `.env`
  with `PROVISIONING_SCALE=1` and the five variables the portal and the console read.
- **Who sees which file.** Each file is in a directory of its own, and a mount is a directory: the
  portal is mounted the estate tenant key's directory alone, the console the owner's alone, and the service all
  three plus its own state directory (`/var/lib/branchleft/control-plane/provisioning`, `1000:1000 0700`).
  A unit test holds that no application is given the other's directory.
- **State.** The service writes `state.json` and `approvals.json` there. A `docker compose down -v`
  is never run, so a disabled or recreated service keeps them.
- **Memory.** Its `mem_limit` of 128 MiB took the stack's five limits to 1792 MiB; the front door's 192 MiB
  (below) takes the six to 1984 MiB, under the `test_control_plane_stack.py` ceiling of 2009 MiB (3009 MiB
  measured available, less the owner's 1000 MiB margin). The fresh-host floor is 2984 MiB to match.
- **First apply recreates the portal and the console.** Their configuration gains two variables and a
  directory mount whether or not the API is enabled, so Compose recreates both once. The 10-second
  window in "How a changed pg_hba.conf reaches the running database" is not measured for this either.

### The journey mail sink token

On a host whose play declares a journey test user (`control_plane_db_identity_journey_user`, set in
`owner_vars/ops1.yml`), the role makes `/var/lib/branchleft/control-plane/journey/mail-sink-token`
(`root:root 0400`, in the journey directory, `root:root 0700`): the
read token of the live-journey mail sink. It is `openssl rand -hex 32`, generated on the host with
`no_log` and printed nowhere, once, when the file is absent or empty. A file that holds a value is
never rewritten, so a second apply changes nothing. Nobody types or holds the value; the owner copies
it from this file into the `live-journey` run's environment on one card. A host with no journey test
user gets no directory and no file. This role alone makes the journey directory, `root:root 0700`; the
`control_plane_db` role no longer makes it, since its journey test user is removed with this change, and
the test that held the two paths equal is gone. Nothing reads the file yet: the route that does stays
absent (404) until a later change mounts it. The token is gated on `control_plane_db_identity_journey_user`,
which is being removed from `owner_vars/ops1.yml`; once it is unset no new token is made, and an
installed token stays until a follow-up removes it.

### The test tenant's register row

With `control_plane_db_controller_enabled` true the provisioning controller reads its tenants from the portal
database, so the apply puts the estate's test tenant there (`tasks/_register_entry.yml`). It pipes
`files/register/demo-tenant.json` to the portal image's register entry program inside the console container:
slot 0 on `app-t1`, under the no-sign-in organisation `none:demo-tenant`. A row already there is left alone, and
a row that differs, or a slot or name another tenant holds, fails the apply with a fixed code
(`register: refused CODE`). The row takes one of the host's places. It holds no media or state folder: the
controller's later steps for this tenant need those, and this does not set them.

### The identity reconciler

With `control_plane_identity_enabled` set, the apply runs the identity reconciler (`tasks/_identity.yml`,
imported once from `tasks/main.yml`, after the isolation policy and before the Nextcloud comparison) in
place of the owner's hand run over SSH. It runs in the applications image, as a one-off container on the
host's network, against the sign-in service's loopback listener on port 8300, and brings the
organisations, project, roles and applications to what the configuration declares. The configuration is
the play's own variables `control_plane_db_identity_hostnames` (four hostnames) and `..._tenants` in
the owner's file for the host: the `control_plane_db` role reads the same
variables, so the two cannot disagree, and this role adds no second home for them.

- **The token** is the sign-in service's own `reconciler.pat`, in a `0700` directory. The service creates it
  with mode `0644`; an apply takes exactly that mode, on a plain file of uid 1000 in that directory, down to `0600`, and
  touches no other. The role then stats it and refuses (`control_plane[identity-token]`) unless it is a
  regular file of uid 1000 at `0600` in a `0700` directory. It is mounted read-only into the container and
  the reconciler reads it itself. The role never reads, copies or widens it, passes only its path, and the
  task that runs the
  container has `no_log`. A canary token in the scenario is looked for in every argument, every recorded
  call and the run's whole log.
- **What the log shows.** One line for each object: `created`, `updated`, `unchanged` or `drift`, then its
  kind and its name, and nothing else. The reconciler follows some lines with a detail in brackets (a role
  list, the redirect addresses that differ); the role cuts it off, and any other line of the reconciler's
  output is withheld, because it may quote a request. A second apply of one commit shows `unchanged` for
  every object and reports no change. To read what drifted, read the sign-in service itself.
- **A failure does not stop the rest of the run, and does end it red.** Drift
  (`control_plane[identity-drift]`, naming the drifted objects), any other failure of the reconciler
  (`control_plane[identity-failed]`), a refusal of the token or the hostnames, or any other failed task of
  the step is recorded in the host fact `control_plane_identity_problem` as one plain message
  (`control_plane[identity-step]`, the failed task, its refusal). The identifiers file is left as it was,
  the roles after this one run, and the last task of the host's play fails on that fact, so the run ends
  red and is seen without holding anything else back. The reconciler never overwrites what it reports as
  drift. Drift is a person's change to the sign-in service; the way out is to read it, put the service or
  the configuration right and apply again.
- **The outcome record** is `/var/lib/branchleft/control-plane/identity-outcome.json` (`root:root`, `0600`),
  one small JSON object of exactly `outcome`, `kinds` and `exit`. The step first removes the record an
  earlier run left and writes `running`, before anything in it can fail. A run that ends before it reaches
  this step leaves the earlier record, and the look shows no age: read it only after a run that got this far. The last task of a clean apply writes `clean`. A rescue writes the word of the failed task, derived
  from its name through the one map `control_plane_identity_outcome_words` (any other task is `other`).
  `kinds` holds kinds only, never a name or a detail: for `drift`, the kinds the reconciler reported as
  drift; for `failed`, `tenants` and `restart`, the kinds it reported as created, updated or drift; otherwise
  none. `exit` is the reconciler's exit code, or `null` when it did not run. The writes report no change and
  never change how the step ends: a failure to write leaves `running` in the file, or no file. Nothing is written in a
  plan, nor when the switch is off. The host look `etc-branchleft` reads it (`signin_run_*` in
  `ansible/tools/README.md`).
- **The identifiers** are installed at `/etc/branchleft/control-plane/identity-outputs.json`, `root:1000`
  mode `0640`, from the reconciler's outputs. They hold identifiers only. The file changes only when its
  content does.
- **An identifiers file that drops a tenant is refused, not written** (`control_plane[identity-tenants]`).
  The reconciler writes the tenant list of the configuration, so a host whose play declares no tenants
  (`control_plane_db_identity_tenants`) makes it write `tenantOrgIds` empty, and the portal would forget the
  tenants of the file a hand run made. Before the install the role reads the tenant keys of the installed
  file and of the new one (the two files hold identifiers and no secret; both reads have `no_log`; only the
  counts are kept and printed, never a tenant's name) and refuses when any tenant of the installed file is
  absent from the new one, an empty list included. With no installed file, nothing is lost and the new
  file is written. The way out is to declare the tenants.
- **A changed file reaches the applications.** `copy` replaces the file by rename, and a
  container that was started on the old file keeps it (Compose mounts the one file as a secret), so the role
  restarts the portal and the console (`docker restart control-plane-portal-1 control-plane-console-1`),
  and `control-plane-frontdoor-1` with them when the front door is not held. It does so
  when any of them started before the file's last change, read from the containers' start times
  (`docker inspect`) and the file's modification time. A repeat apply on the same identifiers restarts
  nothing, because every one of them then started after the file. If the restart fails, the failure is
  recorded like any other and the run ends red, and the next apply restarts them again, since they still
  started before the file. The one after that restarts nothing.
- **No journey test user.** The reconciler creates no sign-in user and takes no password file; the
  journey test user was removed from production identity. A user left on the live instance by an earlier
  run is not removed by this role.
- **A scratch directory a killed run left behind** is removed at the next run; it is never reused.
- **What a plan shows.** With `control_plane_identity_check_supported`, a plan runs the reconciler's read-only
  `--check`: the configuration goes on stdin, so no file is written to the host, the token is mounted
  read-only, and each object prints as `as-wanted`, `would-create` or `differs` with its kind and name, then a
  summary. That variable is on by default exactly while `control_plane_identity_enabled` is off, so the list
  can be read before the reconciler is first run.
  - With the reconciler **off**, a last line gives the check's exit code and its meaning: 0 all as wanted; 3
    something would be created or differs; 4 the sign-in service could not be read; 2 the configuration is
    unusable, or the image has no `--check`; anything else is `unexpected`. Nothing there fails the plan or
    records a problem. If a task fails (a token file open to others, for example), one line names it and the
    plan goes on.
  - An apply with the reconciler **off** runs the same read-only check, never the reconciler. It leaves the
    exit code and the kinds of object that would be created or differ, and no name, in
    `/var/lib/branchleft/control-plane/identity-check.json` (`root:root`, `0600`), which `host-look` prints in
    `etc-branchleft` as `signin_check_*`. The file is removed at the start of every apply, so a check that was
    refused or skipped leaves none.
  - With the reconciler **on**, a plan by default runs nothing, says that the reconciler would run, and still
    refuses missing hostnames. With both variables on, exit 3 fails the plan, and so does any other non-zero
    exit: an object still to create then keeps the apply from starting.
- **The scratch directory** (`/var/lib/branchleft/control-plane/identity-work`, `1000:1000`, `0700`) is made
  and removed inside one run and reports no change, because it is not state of the host: a second apply
  would otherwise never report none. It holds the configuration and the outputs.

The reconciler runs on every apply, not only when something changed: that is how a drift is found, and it is
why a drift ends every later apply of this host red until it is dealt with (a named limit below). The
`control_plane_db` role keeps its guarded `identity` step; it writes the same identifiers file with the
same content, and the owner never needs it once this is on.
The file is made `root:root 0400`, and the reader's tasks (step 10) then change its group and mode
only, to `root:mailsink 0440`, on every run, so the sink reader's account can read it and no other
account can. The content is never touched, and the directory stays `root:root 0700`.

### The mail sink reader

One container reads the mail the live journey's test sink stores. This role puts its host side in
place; it does not build or pull its image.

- **The firewall comes first.** The reader publishes one port on one private address. Until the
  `deploy_tooling` role's policy refuses that port to every source but the edge, any host on the
  private network could reach it, with only the bearer token in the way. That policy change is
  delivered before this one, and the reader must not be started before it is on the host. The
  role installs the policy in the tasks before the reader's, so within one apply the order holds;
  across two changes, merge and apply the firewall change first.
- **Accounts.** The group `mailsink` (gid 10100) and the account `sink-reader` (uid 10101), with
  `mailsink` as its primary group, a system account, no login shell, no home. The ids are fixed so
  that a file's owner means the same on the host and inside a container started with `--user`. A
  name or an id already held by something else stops the run (`control_plane[sink-id-held]`) and
  nothing is moved.
- **The sink directory** (`/var/lib/branchleft/mail-sink`, `root:mailsink`, `2770`, setgid so that a
  file made there keeps the group), made on every host the role serves: the demo lifecycle worker is
  held off until it exists.
- **The unit** (`branchleft-sink-reader.service`) runs the broker image's mail sink reader. It
  publishes one port on one private address, mounts the token file and the sink directory and
  nothing else, and is given no database address, no signing key and no mail login. It is enabled
  when the token file exists (and started on the run that enables it), and held stopped and disabled
  when it does not. It is a
  static file, copied byte for byte and never templated, so the flags of its `docker run` can be
  read in the file; it restates the paths and ids in `vars/main.yml`, and a unit test holds the two
  equal. The container is started with `--pull never` and `--no-healthcheck` (the image's baked
  health check probes a port this process does not serve, so it would show unhealthy).
- **A host whose pinned image lacks the program.** The unit's `ExecCondition=` runs `test -f` on the
  program inside the pinned image (no network, no mount, no capability). The container exits 1 when
  the file is absent, and systemd treats an exit code of 1 through 254 from `ExecCondition=` as a
  skip, not a failure (`systemd.service(5)`), so the unit stays inactive and does not crash-loop
  into `failed`. A missing image (`--pull never`) or a Docker error also exits within that range and
  also skips, so the check is quiet by design: whether the reader runs is read from
  `systemctl is-active`, not from a failed unit. Because of that skip the role does not hold a
  standing `state: started` on the unit (it would be issued, and reported as a change, on every apply
  of a host whose pin has no program): it starts the unit once, on the run that enabled it, and a
  second apply of the same commit changes nothing. After that the stack's unit, a changed unit file
  (the restart handler) and `Restart=on-failure` look after it, so an apply does not restart a
  reader someone stopped by hand. The restart handler does not run in check mode, as a unit file that
  the copy reports as changed is not written there and the module fails on a unit systemd does not
  know yet.
- **How a new image pin reaches it.** The unit reads `/etc/branchleft/control-plane.image.env`
  every time it starts, as the stack's unit does. It is tied to the stack's unit three ways, all in
  the file: `After=` orders its start after the stack's, `PartOf=` makes a stop or restart of the
  stack's unit stop or restart it, and `[Install] WantedBy=` the stack's unit makes enabling it link
  it under the stack's unit (the role enables it), so a start of the stack starts it too. The
  deploy wrapper restarts the stack's unit when it pins a new image. `PartOf=` alone would only
  restart a reader that is already running (`systemd.unit(5)`: it propagates stopping and
  restarting); the `WantedBy=` link is what starts one that an earlier skip left inactive. So after
  a pin that carries the program, the next stack restart starts the reader, and every later pin
  restarts it onto the new image. The restart costs the reader a few seconds, and the sink
  directory holds what it stored.
- **Plan output.** The unit is copied with `diff: false` (ANS-16): one line of it names the mounted
  token file in a form the plan's secret scan reads as an assignment, and the name is the
  application's own. It holds no secret.

### The front door

The stack's `frontdoor` service (ghost-platform `portal/apps`, `src/frontdoor`) is the prospects' entry: the demo
request form behind the prospect sign-in, on `start.publicpress.co.uk` through the edge (`sites.ts`, port 8304 on
ops1's private address). It runs from the applications image (`node dist/frontdoor/main.js`), behind the `apps`
profile with the portal and the console, with a 192 MiB limit counted in the stack's total, and holds two
secret files and nothing else: the identity outputs file and the prospect login's connection file.

- **Its login.** The prospect login (`portal_prospect_login`, member of `portal_prospect` alone: INSERT and a
  column-limited SELECT on the demo-request tables) is made and its credential kept by the `control_plane_db`
  delivery, which also sets the file to `root:1000 0640` so the container's user reads it through the group
  (that role's README, "The front door's credential"). `pg_hba.conf` admits the login to the `portal` database
  only. This role makes neither.
- **Held by its switch.** `control_plane_frontdoor_switch_on` is `false` by default. While it is off the front
  door is held whatever its inputs say: the role copies `stack/frontdoor.held.yml` to `frontdoor.switch.yml`
  beside `compose.yml` (scale 0), runs no container, and prints `control_plane[frontdoor-held]` saying the switch
  is off. It stays held after the failed start, and comes back by a reviewed change once the cause is fixed; the
  input checks below then apply.
- **The replica count is a literal in a file, not in `compose.yml`.** `compose.yml`'s `frontdoor` service
  `extends` `frontdoor.switch.yml` for `scale` alone. The role copies that file from `frontdoor.held.yml` (scale 0)
  or `frontdoor.on.yml` (scale 1), so no `${...}` sits on the scale line. The earlier `${FRONTDOOR_SCALE:-0}` was
  followed by a refused stack start on ops1, and the cause is not proven. `stack_keys_check.py` allows this one
  `extends` only, and reads both source files: each must hold nothing but `services.frontdoor.scale` set to 0 or 1.
  The copy is kept beside the old one like the other stack files, so the rescue of a failed start puts the old one
  back.
- **Held alone while an input is missing.** The front door cannot start without its credential and the identity
  outputs file, and a service that cannot start fails the whole stack's start. So while the credential file is
  absent, or the outputs file is absent or names no prospect application and organisation (the owner's identity
  step writes it), the role copies `frontdoor.held.yml`. The `frontdoor` service then runs no container,
  every other service plans and applies as usual, and the run prints one line,
  `control_plane[frontdoor-held]`, that names what is missing. When both are there and the switch is on, the role
  copies `frontdoor.on.yml` and the front door starts. No value is printed; only file attributes and the shape of
  the outputs text are read.
- **Its inputs are delivered before it is.** The role reads the two inputs before the identity reconciler runs, so
  an apply that first writes the prospect application into the outputs file starts the front door on the next
  apply, not on its own. The release applies a host twice and refuses a second apply that changes anything, so the
  outputs file must name the prospect application before a change that lets the front door start is delivered. The
  `etc-branchleft` host look says whether it does.
- **The problem-report address.** The owner's host input `control_plane_frontdoor_problem_email` (ops1, optional) is
  written to the stack's `.env` as `FRONTDOOR_PROBLEM_EMAIL=` on its own line, and `compose.yml` passes it to the
  `frontdoor` service as `${FRONTDOOR_PROBLEM_EMAIL:-}`. The role has no default: the value is seeded on the host by the
  owner (`--set`). Empty writes no line and the service gets an empty value, which the application reads as no address.
  The copy task has `diff: false`, so a plan never prints the address.
- **Still refused.** The credential file's group and mode are the one thing the role refuses outright: an apply
  stops before it writes anything, with `control_plane[frontdoor-credential-unsafe]`, when the file exists but is
  not group 1000 mode 0640. A plan only warns, because the database role earlier in the same apply sets the group
  and mode after the plan has read them. The identity outputs file is also named by the portal and the console,
  so when it is absent the existing `control_plane[secret-file-missing]` refusal still stops the whole stack. A
  missing prospect credential does not do that: the front door alone is held. A host with no stack yet is the
  owner's first deploy and is asked nothing for the held state. The path, group and mode are copies of
  `control_plane_db`'s (a role imports no role), held equal by a unit test.
- **The health route.** Signed out, every route of the front door but `/healthz` answers 401, a redirect or
  404, so the external probes (the status page and the Prometheus blackbox target, from `sites.ts`'s `probePath`)
  read `/healthz`, which answers 200 to anyone. The container's own probe asks for the form page and accepts
  any answer below 500 without following a redirect, so an image built before `/healthz` existed still starts
  and a stack is never rolled back over a probe. The pin the apply moves to must be an image that has it.
- **The portal and the console are untouched by it.** The service adds a container and a secret mount of its own;
  neither the portal's nor the console's configuration changes, so Compose has no reason to recreate them for it.

### Trial sign-in links

`control_plane_break_glass_enabled` (off by default) makes the break-glass key once, root-only, and
publishes its public half. The front door is then given `FRONTDOOR_TRIAL_ZONE` (the demo zone) and
`FRONTDOOR_TRIAL_SIGN_IN_KEY_FILE`, a copy of the key that root and group 1000 can read, mounted as a
compose secret. Off, the copy is empty and neither setting is written, so there is no sign-in button.

### The demo lifecycle worker

One container does one pass of the demo lifecycle each time its timer fires: it reads the control
plane's database, calls the broker, writes to the sink directory and mails the owner. This role puts
its host side in place; it does not build or pull its image.

- **Account.** `demo-lifecycle` (uid 10102), a system account, no login shell, no home, with
  `mailsink` (gid 10100, made for the reader) as its primary group. It shares the sink directory
  with the reader through that group and nothing else: every file the worker needs for itself is
  owned by its own uid, so no file is made readable to the group. A name or an id already held by
  something else stops the run (`control_plane[lifecycle-id-held]`) and nothing is moved.
- **Its two secrets, as copies.** The worker runs as its own uid, which can read neither original:
  the database login address (`/etc/branchleft/control-plane/provisioner-database-url`, made by the
  `control_plane_db` role as `root:root 0600` and, by that role's control C27, never mounted into a
  container) and the mail collector's login (`/etc/branchleft/sealed/collector-smtp-password`,
  `root:root 0600`, opened by the `host_age_identity` role earlier in the same play). The worker signs in as
  `collector@trypublicpress.co.uk` and sends as `hello@trypublicpress.co.uk`, the only name a reader sees.
  An image whose program refuses a sender that differs from its login does not start with these
  settings, so the newer image reaches the host before the worker is switched on. A changed or closed
  login stops the trial mail and the collector's mail together.
  The portal's own mail password file is not read or written for the worker. The role copies each, on the host (`remote_src`, `no_log`, no diff), to
  `/etc/branchleft/demo-lifecycle/database-url` and `smtp-password`, owned by `demo-lifecycle` at
  mode `0400`, group `root`, in a directory that is `root:root 0700`, so only root can enter it. The copy is made only while the
  original exists and holds a value, and again whenever the original's content changes; owner, group
  and mode are set on every run. The unit mounts the copies and never the originals. **The originals
  stay root-only, and C27 holds for them.** This is a deliberate second copy of the insert-only
  provisioner credential and of the mail login, for the one process that uses each; a change to either
  original reaches the worker at the next run of this role. An original that is emptied or removed
  leaves the old copy in place (the timer is held to the copy's existence, not to the original's).
- **The broker signing key** is the worker's request-signing key, at
  `/etc/branchleft/demo-lifecycle/broker-signing-key`. The unit has a `ConditionPathExists=` on it and
  the timer is held until it exists. The switch `control_plane_lifecycle_own_key_enabled` says who
  makes it, and it is on by default:
  - **Off.** This role does not touch the key. The work that opens the tunnel provides
    it, owned by uid 10102 at a mode of `0400`; nothing here can see that.
  - **On (the default).** This role makes the key on the host itself, once, from random bytes, and
    keeps it. It is owned by uid 10102 at `0400`; a later run corrects only that owner and mode and
    never rewrites its bytes. A link, a file that is not regular, or a file of another size stops the role with a fixed
    code and nothing is changed. The private half is never printed, logged or put in a message. Only
    its public half is published, as 64 lower-case hex digits and a line feed, at
    `/etc/branchleft/broker-request-key.pub`, where the host look reads it.
  - The demo host accepts this key only after its public half is merged into `broker_deploy`
    (`files/broker-verify-key.hex`, with the SHA-256 of the 32 raw bytes in
    `broker_deploy_verify_key_sha256`) and delivered to demo1. Until then a key made here is not yet
    accepted by anything.
- **The three inputs** are in "Inputs". The role writes the environment file (no secret; it holds
  the owner's own address, so it is `root:root 0600`) and `estate.json` only when all three are set
  and the drain list names the demo host. The estate file is not typed: see "The demo estate".
- **The unit** (`branchleft-demo-lifecycle.service`, one pass, started by
  `branchleft-demo-lifecycle.timer` every minute) joins the stack's network, publishes nothing, and
  mounts the database address copy, the signing key, the estate file, the mail login copy, the
  trial mail list and, while its switch is on, the break-glass public key (read only), and the sink and its own state directory (writable). It is started with `--pull never`
  and `--no-healthcheck` (the image's baked health check probes a port this process does not serve).
- **The trial mail switch** (`control_plane_lifecycle_arrival_accounts` in `vars/main.yml`, set to
  `listed` for release 7b). `''` means nobody; `listed` means the address the owner seals and the invitees in `control_plane_trial_invitees`, and only those. `everyone`
  is refused by name, before anything is written: opening trials to the public is the owner's decision.
  With `listed`, the environment file names the program's three settings, and the list file
  (`/etc/branchleft/demo-lifecycle/arrival-accounts`, `demo-lifecycle:root 0400`, always present) holds the
  owner's sealed address and the invitees, one a line, and never `demo_lifecycle_owner_email`. The same
  addresses are the front door's account list and the reconciler's invitations. `control_plane_trial_invitees` is an optional
  host input of addresses separated by commas; an entry that is not one plain address stops the play.
  A missing or malformed sealed address adds nothing: with no invitee the list is empty, nobody is
  mailed, and the play does not stop. Off, the list is emptied on
  the next run, so the address does not stay in the file. The page address
  (`control_plane_lifecycle_trial_page_url`) is `https://portal.publicpress.co.uk/`, so with `listed` real
  mail goes to the listed addresses, with that page address in it.
- **When the timer runs.** One expression, `control_plane_lifecycle_ready` in `vars/main.yml`: the
  three inputs are set and every file and directory in `control_plane_lifecycle_required_paths`
  exists (the signing key, the two copies, the estate file, the trial mail list and the sink
  directory). Then the timer is enabled and started; otherwise it is stopped and disabled, so a file
  that has not arrived yet leaves the worker inert and not failing every minute.
- **Static units.** The service and the timer in `files/` are copied byte for byte and never
  templated. They restate the paths and ids in `vars/main.yml`, and a unit test holds the two equal.
  The image is the one in `/etc/branchleft/control-plane.image.env`. Neither has a line the plan's
  secret scan withholds, so both show their diff.

### The demo estate

The estate file is what is the same for every demo: where the demos live and the posture each is held
to. Nothing in it is typed for this host. `control_plane_lifecycle_estate` in `vars/main.yml` builds
it from the places the repository already holds each field, so a change there reaches the worker at
the next apply and the two cannot disagree:

| Field                                                               | Read from                                                                                                                     |
| ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `zones` (demo zone, platform zone, owned domains, demo mail domain) | `roles/broker_deploy/templates/broker.env.j2`, the file the demo host's broker is installed from                              |
| `uidBase`                                                           | `UID_BASE` in the demo host's slot program, `roles/demo1_build/files/ghost-platform/demo-host/provision/branchleft_slot.py`   |
| `appPortBase`, `healthPortBase`                                     | `APP_PORT_BASE` and `HEALTH_PORT_BASE` in the same directory's `health_router.py`                                             |
| `image`                                                             | the name is `SLOT_IMAGE_NAME` in the slot program; the digest is the input `demo_lifecycle_image_digest`                      |
| `appHostIp`                                                         | the `app_host_ip` of the one `kind: demo` entry of `mail_collector_hosts`, the address the collector dials to drain that host |

The reads are lookups of repository files, made only when the files are written; a field the file
does not hold stops the run, never a default. No demo host named in `mail_collector_hosts` is the
safe state: the worker is not ready and its timer stays off.

Fields with no file to read are constants in `vars/main.yml`, each with where its value is written:
the mail ceilings (20 per slot, 100 for the estate, the mail collector's own defaults for a demo), the
data and spool roots (`/data`, `/var/spool`), the caps (one CPU, 512 shares, 256 processes, 4096 open
files) and the limits (no member or staff cap for now, both `null`). The roots and the caps are the
posture of the demo that was started by hand first, in the platform repository's `slot0Descriptor.ts`.

### Blocked on

The timer stays off until four things exist. Until then the rest of this role is delivered and idle,
which is the safe state:

1. **The owner's address** (`demo_lifecycle_owner_email`). It comes either from the host's inputs, or
   sealed: a root-only, one-line file at `/etc/branchleft/sealed/demo-lifecycle-owner-email`, made by
   the `host_age_identity` role earlier in the same play. The sealed file is read whenever it exists as a
   regular file, also when the inputs give an address. The worker's copy uses the input when one is
   given, else the sealed address. The trial mail list holds the sealed address and `control_plane_trial_invitees`, never the copy's input.
   A sealed value that is not one plain address does not stop the play: it is not used, a debug line
   says so, and the value is never printed. Where the sealed address is missing or bad and no input
   is given, the worker stays off.
   The sealed address, never the input, is also the portal's and the front door's alpha owner address:
   when it is one plain address the interpolation file carries it as `PORTAL_ALPHA_OWNER_ADDRESS`, so a
   person whose verified sign-in address it is may upgrade a trial to Essentials and sign up with no
   trial. It needs no host input. `control_plane_portal_alpha_owner_subject` still admits its subject too.
2. **The image digest** (`demo_lifecycle_image_digest`). ops1's is in `ansible/owner_vars/ops1.yml`:
   the site image the demo host already holds, which it does not pull.
3. **A `kind: demo` entry in `mail_collector_hosts`**, the demo host the mail collector drains. ops1's
   is in the same file. Naming the host does not start the collector, which also needs a sending server.
4. **The broker signing key**, at `/etc/branchleft/demo-lifecycle/broker-signing-key`, owned by uid
   10102 at mode `0400`. This role makes it on the host while
   `control_plane_lifecycle_own_key_enabled` is on, which is the default. The demo host accepts
   the key only after its public half is merged into `broker_deploy` and delivered to demo1.

The broker's address is set. The role refuses a broker address that is not an `http` address of a
private IPv4 address, so a loopback address or a name is refused, because a loopback address inside
the worker's container is the container itself.

### What the role does not do

- It does not generate the secrets. The runbook generated them on the host with
  `openssl`. Here they are inputs, so the value that reaches the host is the one
  the gated run was given. Where those values come from is a decision for the
  secrets pattern (`ansible/patterns/secrets_and_no_log`), not this role.
- It does not configure the mail provider or the owner's own sign-in. The identity reconciler and
  its outputs file are in this role, off until `control_plane_identity_enabled` is set (next section
  but one).
- It does not install the deploy wrapper, the shared Compose unit template
  `branchleft-compose@.service`, or the Docker engine. Those are the deploy
  tooling and host baseline roles. The role calls the wrapper and enables the
  unit; it does not provide either.
- It does not delete a file that was removed from the stack directory, except the
  access rules at their old path (`/opt/branchleft/control-plane/pg_hba.conf`). The
  runbook's rsync used `--delete`; this role copies, and any other removed file stays
  on the host until someone removes it by hand.

### The preflight on a host Nextcloud shares

`ops1` runs Nextcloud beside the control plane, has no swap, and holds the only copy of
Nextcloud's data. The role's first tasks and its last task use the module
`library/control_plane_preflight.py`, which only reads, so check mode runs it too and a plan
shows a refusal:

1. **Collisions, first of all, on every run.** The run is refused, before any task that reads or
   writes the host, if a Compose project name or a volume name the deploy is configured with is
   Nextcloud's: the role's `control_plane_project_name`, the project directory's name, the unit's
   instance, the `name:` of either Compose file, and every volume the Compose files would create
   (a volume's `name:` if it has one, else the project name, an underscore and its key; an
   external volume by its key). Project names are compared without regard to case. A name that
   holds `$` is filled in when Compose runs, so it cannot be shown to differ and is refused. The
   refusal codes are `project-collision`, `volume-collision` and `unverifiable-name`.
2. **Room, then the first record.** Where the role would start or change containers
   (`control_plane_bring_up` or `control_plane_start_units`), the run is refused if the memory
   available is under the floor, or the free space on `/` or on Docker's data root is under the
   floor (`memory-low`, `disk-low`), and the record is taken: memory, swap, free disk, how many
   containers the stack has, and Nextcloud's containers (id, name, creation and start time,
   state, restart count, image, Compose project, configuration hash, project directory, health),
   volumes (name, creation time, mount point, project) and Compose project. A figure the module
   cannot read is a refusal (`memory-unreadable`, `disk-unreadable`, `docker-unreadable`), never
   a pass.
   The same snapshot refuses unless Nextcloud is running and every one of its containers reports
   health `healthy` (`nextcloud-unhealthy`). This is the runbook's STOP before a deploy on a host
   it shares, now enforced here: the health is read from the host's own `docker inspect`, not from
   a request made from outside. The compare does not judge health, as before.
   `control_plane_allow_unhealthy_nextcloud` (off by default) skips this whole check, not only
   the health: a missing, stopped or paused Nextcloud container also passes while it is on, and
   the run warns that the check is not applied.
   The other exception is a plan. `ops1` runs `nextcloud_stack`, which repairs Nextcloud, before
   this role, and that role writes nothing in check mode, so a plan on an unhealthy Nextcloud
   would refuse here and the gated delivery would leave the host out of the apply that repairs it.
   So in check mode only, and only when `nextcloud_stack` is listed earlier in the same play
   (`control_plane_nextcloud_repair_runs_first`, read from the play's own role list in
   `vars/main.yml`, not an input), the snapshot prints a warning that names the unhealthy
   container, sets `nextcloud_health_deferred` in the printed record, and goes on. The floors and
   the collision check are not relaxed. A real run never defers: it refuses if Nextcloud is
   still unhealthy after the repair role has run. A play that lists the repair role later, or
   not at all, refuses in a plan as before.
3. **The comparison, last of all.** The record is taken again and the run fails
   (`nextcloud-changed`) if any container or volume of Nextcloud's is gone, new or differs in any
   field above except health, or if its containers' Compose project differs. Health is recorded
   and not compared: it moves with load and a restart shows in the start time and the count. Both
   records are printed.

The floors are constants in `vars/main.yml`, so an inventory or play variable cannot lower them:
memory 2984 MiB available while the stack has no container (the six hard limits, 1984 MiB, plus
a margin of 1000 MiB), 1000 MiB once it has one (its memory is then already in use, and 2984
would refuse an ordinary re-apply on a host that has run it), and 5120 MiB free disk on each of
the two file systems. They are the figures of the delivery runbook, in the units `free -m` and
`df -BM` print.

Nextcloud's project name and its two volume names are constants of the module. A unit test
holds them equal to `hetzner/nextcloud1/stack/compose.yml`, so renaming them there fails a test.
The module reads Docker with five fixed commands (`info`, `ps --all`, `inspect`, `volume ls`,
`volume inspect`) and a format that names fields, never a container's environment, because
Nextcloud's containers hold credentials there.

## Interface

`meta/argument_specs.yml` declares the inputs. None is required. They are
`control_plane_app_image` (a digest-pinned reference, not a secret),
`control_plane_env_content` and `control_plane_masterkey` (secrets, `no_log: true`).
Two switches, `control_plane_bring_up` and `control_plane_start_units`, default to
`true`. `vars/main.yml` holds the paths of the stack. They are not inputs. The demo lifecycle worker adds
three more, empty by default (`demo_lifecycle_broker_url`, `demo_lifecycle_owner_email`,
`demo_lifecycle_image_digest`). The owner's address is a host input, or else the sealed file named under
"Blocked on"; the other two are the owner's variables for the host.

### Inputs

An empty string counts as not given.

- **The demo lifecycle worker's three inputs** are not secrets. `demo_lifecycle_broker_url` is an
  `http` address whose host is a private IPv4 address (10/8, 172.16/12 or 192.168/16), with an
  optional port and an optional path of plain characters, and no login, query or fragment. It is
  never `127.0.0.1` and never a name: the worker runs in a container, where a loopback address is the
  container itself (see "Blocked on"). On ops1 it is the trial broker network's gateway,
  `172.31.250.1`, which only the worker's network reaches (`broker_tunnel_client` README, "The trial
  broker network"). The worker's unit joins that network as well as `control-plane_default`, and its
  start fails by name if the network is missing. `demo_lifecycle_owner_email` is one address with a plain
  local part and a dotted host; it is the owner's own address, so it is a **host input** of ops1
  (`host_inputs`, optional, typed once with the seed tool) and never a value in this repository.
  `demo_lifecycle_image_digest` is `sha256:` and 64 lower-case hex digits. The two strings go into an
  environment file that Docker reads as plain lines, so a value with a space, a quote, a backslash,
  a dollar sign or a hash is refused. A bad value stops the run before anything is written, with
  `control_plane[demo-lifecycle-broker-url]`, `control_plane[demo-lifecycle-owner-email]` or
  `control_plane[demo-lifecycle-image-digest]`, naming the input and never its value. The estate is
  not an input (see "The demo estate"); a drain list that names two demo hosts is refused with
  `control_plane[demo-lifecycle-demo-host]`. Empty is allowed: the files are not written and the timer is held off
  until all three are set. The names are the worker's own, so the lint rule that asks for this
  role's prefix is waived on each default.

- **The portal's support mail** (Professional enquiries). Its addresses and the mx1 host are
  literals in `compose.yml`, which the role copies; the test
  `test_the_portal_support_mail_goes_to_sales_through_mx1_as_its_own_login` pins them. Its
  password is the optional input `control_plane_portal_support_smtp_password` (the sales@
  submission credential on mx1), delivered from the host's inputs (`host_inputs`, ops1's row, key
  of the same name). Given, the role writes `/etc/branchleft/control-plane/portal-support/smtp-password`
  (root:1000, 0440, no_log) on every run; absent, nothing is written and the portal starts with
  support off, every `/support` path answering 404. A changed value is written by the next run but
  reaches the portal only when the portal restarts.

- **The two secrets** are write-once, so the role needs a value only for a file that
  holds none. If `/etc/branchleft/control-plane.env` (or the master key file) is absent
  or empty and its content was not given, the run stops first with
  `control_plane[env-missing]` (or `control_plane[masterkey-missing]`), before any
  directory, file or container is touched. The message names the input and the
  path and never a value. A host that already runs the stack needs neither input.
  A fresh host needs both, once.
- **Every compose secret file must exist before a start.** The role reads the top-level
  `secrets:` of the `compose.yml` it delivers (`control_plane_compose_secret_files`, one
  expression, no second list) and stats each file. With the units on, an apply that finds any
  absent stops with `control_plane[secret-file-missing]` before the compose files are delivered,
  naming the paths and no value, so the running stack and its compose file stay as they were.
  On 8 Dec a compose file mounted a file ops1 did not have, the start failed inside the deploy
  wrapper (which restores only the image pin) and the console was down for four hours. Check mode
  skips the refusal, because a plan makes no file and an absent one may be made by the apply
  (`control_plane_db` writes the URL files and the identity outputs when its steps run); so a
  plan on a host that lacks one is not red, and the apply is. A run with the units off is not
  refused, and neither is a host whose stack is not deployed (no portal container): the database
  URLs and the identity outputs are made by `control_plane_db` steps that need the database and
  the sign-in service, which on a fresh host only this role's bring-up starts, after the check.
  Refused there, the first apply could never get the host to where those steps run.
- **The image** is not a secret. When `control_plane_app_image` is given it is used
  as given: it is the way to upgrade. When it is not given, the role takes the digest
  in the deploy wrapper's record of its last pin, `/etc/branchleft/control-plane.image.env`
  (one line, `IMAGE=<reference>`), if the file holds one. Otherwise it reads the image
  the stack's running portal container was created from, with two read-only
  commands (`docker ps` filtered on the Compose project `control-plane`, the service
  `portal` and `oneoff=False`, then `docker inspect` of that container), which run
  in check mode too and change nothing. The image used is then the one already
  deployed, so a run changes no image. A running tag is not a dead end: the record, which
  the wrapper only writes as a digest, is read first. The host is the source of truth for the image
  until a pin is given. With no pin and no portal container the run stops with
  `control_plane[image-missing]`; an image that is not `NAME@sha256:` and 64 hex digits
  stops it with `control_plane[image-not-pinned]`, as the deploy wrapper would.
- **The record and the running image must agree.** With no pin, the record is what a restart of
  the unit would run and the running portal container is what runs now. When both are digests
  and the digests differ (a failed upgrade that left the pin in place, a hand edit), the run
  stops with `control_plane[image-drift]`, names both images (names and digests, no secret) and
  writes nothing; it would otherwise have moved the portal and the console to the record's
  digest. Only the digests are compared, so the same bytes under another name pass. A pin
  given skips the check, because the pin is the image meant, and so does a running image that is
  not a digest. The run then reads Docker whenever no pin is given. The refusal shows in a plan,
  because the two reads run in check mode.
- **The record holds one `IMAGE=` line.** The role takes the first digest line and systemd,
  reading the file as an environment file, the last. A record with more than one `IMAGE=` line
  stops the run with `control_plane[image-record-duplicate]`, naming the file. It is read only
  when no pin is given; the deploy wrapper rewrites the whole file when it deploys a pin.

- **The identity reconciler** is off unless `control_plane_identity_enabled` is true. On, the four
  hostnames of `control_plane_db_identity_hostnames` must be set, or the step is recorded as not
  completed with `control_plane[identity-hostname]`, in a plan too, before anything runs. The image it
  runs in is the one the stack runs (the effective image above).

### A host where the stack already runs

A stack is deployed when its portal container exists. Then the role does not run
Compose itself: no `up` of the database, no init phase, no `up` of the sign-in service.
The deploy wrapper restarts the stack's unit, and the unit starts the stack with its
own environment: the `EnvironmentFile` pair of `branchleft-compose@.service` read by
systemd, the project name in `compose.yml` and the project directory. That is by
construction the configuration the containers were started with, so Compose finds
every container unchanged and recreates none. The role's own `docker compose
--env-file` reads the same file with Compose's parser, and a password with a `$`, a `#`
or a quote in it parses differently there. That would be a changed config and Compose
would recreate the database, so the role leaves a running stack to the unit. A fresh host
still uses the direct commands, because the unit cannot start the applications before the
database and the sign-in service exist.

A change to a service's block in `compose.yml` is a changed config for that service alone, and
the next deploy wrapper run recreates just that service. The two applications carry their
trusted proxy list (`PORTAL_TRUSTED_PROXIES` and `CONSOLE_TRUSTED_PROXIES`, the edge's private
address, written once in the file and taken by alias) in their own `environment:` block, because
the environment file reaches the containers only through `${VAR}` references in the compose
file. Delivering that change recreates `portal` and `console` once, on the image the wrapper
last pinned, and leaves `db` and `zitadel` as they are. It does not move the image: the role
keeps the running image unless `control_plane_app_image` is given. On ops1 that value comes from
`owner_vars/ops1.yml`, so a pin merged there is what moves it, through the gated apply.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`; the role's
  `min_ansible_version` is that version and the harness checks it.
- No collections beyond `ansible.builtin` and the `ansible.builtin` modules
  named above. The Docker bring-up uses `ansible.builtin.command` with explicit
  arguments, so no Docker collection is needed.
- Target: Debian 13 with Docker Compose v2, systemd and the DOCKER-USER chain
  present (the app-host baseline). The role runs as root.
- The files come from this repository through the links in `files/`, so it must
  run from a checkout of the whole repository, which is what the gated pull
  delivers (ANS-17).
- Before the first run, the deploy wrapper, the shared unit template and the
  Docker daemon must already be on the host.

## What it changes on a host

- Nothing, by the preflight: it reads memory, disk and Docker and writes nothing.
- `/etc/branchleft` (`0755`), `/etc/branchleft/control-plane` (`0750`),
  `/var/lib/branchleft/control-plane/zitadel-state` (`0700`, owned `1000:1000`).
- `/etc/branchleft/control-plane.env` (`0600`, root) and
  `/etc/branchleft/control-plane/zitadel-masterkey` (`0400`, `1000:1000`), each
  created once, with their content written once. On every run their owner, group
  and mode are set back to these values, and their content is not changed.
- `/opt/branchleft/control-plane` (`0755`), its `placement` and `postgres` subdirectories (`0755`) and its
  four files (`0644`), among them `placement/estate.json` and `postgres/pg_hba.conf`. The old
  `/opt/branchleft/control-plane/pg_hba.conf` is removed after the deploy wrapper.
- The running database's configuration is reloaded on every apply (no restart, no
  dropped connection).
- Containers: on a fresh host only, the database and the sign-in service are started
  and healthy and the init phase runs once. On a host where the stack runs, the role
  starts no container itself.
- The stack's unit is enabled and active; the deploy wrapper writes its image pin. On
  every run the role restarts the unit through the wrapper, which costs one registry pull
  and one start against the unit's start limit (five starts in an hour).
- `/usr/local/sbin/branchleft-docker-user-policy` (`0755`) and
  `/etc/systemd/system/branchleft-docker-user-policy.service` (`0644`). The
  policy is applied when either changed, and at every boot after.
- With the reconciler enabled: `/etc/branchleft/control-plane/identity-outputs.json` (`root:1000`, `0640`),
  the sign-in service's own objects (through the reconciler, never a drifted one).
  One one-off container runs per apply and leaves nothing (`--rm`).
- The group `mailsink` (gid 10100) and the account `sink-reader` (10101), created if absent and
  never changed or removed.
- On a host that declares a journey test user: `/var/lib/branchleft/mail-sink` (`root:mailsink`,
  `2770`), and the group and mode of the journey mail sink token, now `root:mailsink 0440`.
- `/etc/systemd/system/branchleft-sink-reader.service` (`0644`), then a daemon reload; the reader
  is enabled (and started on that run), or stopped and disabled, as in "The mail sink reader". A change to the
  unit restarts it only where it is meant to run.
- The account `demo-lifecycle` (10102), created if absent and never changed or removed.
- `/etc/branchleft/demo-lifecycle` (`root:root 0700`) and `/var/lib/branchleft/demo-lifecycle`
  (`demo-lifecycle:mailsink`, `0755`); when the three inputs are set, `lifecycle.env` and
  `estate.json` in the first (`root`, `0644`, public values only; the environment file is `0600`); and,
  while the originals exist and
  hold a value, `database-url` and `smtp-password` in the first (`demo-lifecycle:root`, `0400`).
- `/etc/systemd/system/branchleft-demo-lifecycle.service` and `branchleft-demo-lifecycle.timer`
  (`0644`), then a daemon reload; the timer is started and enabled, or stopped and disabled, as in
  "The demo lifecycle worker".

### Writing a secret without an exposure window

Ansible's `copy` moves a new file into place at the mode `0666` minus the umask
(`0644`), and only then applies the role's mode. The environment file sits in
`/etc/branchleft`, which is `0755`, so a file created with its content would be
readable by anyone for that moment. The runbook closed this with `umask 077`.

The chosen approach is create-empty-then-fill. For each of the two secrets:

1. `copy` with empty content and `force: false` creates the file empty, at its
   final owner and mode (`root` `0600`; `1000:1000` `0400`). If the file exists
   it is left alone. A brief wider mode on an empty file exposes nothing.
2. The content is then written into the existing file. Ansible's `atomic_move`
   keeps an existing destination's mode and owner, so the new content is never
   at a wider mode than the file it replaces.
3. The content write has the condition "the file is absent or zero bytes long".
   That condition is the write-once rule: a file that holds a value is never
   written again. A run that stopped between steps 1 and 2 leaves an empty file,
   which the next run fills.

The directory `/etc/branchleft` stays `0755`: other roles' units and the deploy
tooling read files in it, so its mode is not this role's to narrow. A person who
puts a file in it by hand can still choose a wider mode. The task "Set the owner,
group and mode of each secret file on every run" corrects the owner, group and
mode of the two files it owns at every run, from the one list in
`control_plane_secret_files`. The create-empty and fill tasks read their owner
and mode from that list too, so the values are not written twice.

### Differences from the runbook

- On a host where the stack already runs the init phase is not run
  and no stamp is written: the stack's existence is the evidence that it ran.
  Where the stack is not deployed, the init phase runs when the stamp is absent,
  which is the check the runbook made by hand.
- The isolation reconciler is restarted only when it or its unit changed. The
  installer the runbook ran restarted it on every run. The unit reasserts the
  policy at boot and after a Docker restart either way.
- Compose is started with `changed_when: false`. Compose's `--wait` fails the
  task when a service is unhealthy, and that is the check; Compose reports the
  containers it changed, and the task does not record them as Ansible changes.
  This keeps a second apply of one commit at zero changes.

## How to test it

From the repository root, with the tools installed as `ansible/README.md`
describes (Docker running locally, Python 3.12 or later):

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/control_plane
```

The unit tests of the copy and the undo, from the role directory (they run no container):

```text
python3 -B -m unittest discover -s tests/unit -p 'test_control_plane_version_copy.py'
```

The scenario in `molecule/default/` runs one systemd container with the Docker
and systemd bring-up switched off. `converge.yml` applies the role. The second
converge is the idempotence step. `verify.yml` checks:

- the owner and mode of every directory and file the role writes;
- that each stack file and each isolation file is byte-equal to its source in
  the repository, read by the controller and not through the role's links;
- that the environment file and the master key hold exactly the first apply's
  throwaway values;
- the write-once rule: the role is applied again with different values and both
  files must still hold the first values;
- the widened files: both files are widened by hand (owner, group and mode), the
  role is applied again, and each file's owner, group and mode must be back to
  the declared values, with the first values still in place;
- the interrupted run: both files are emptied by hand, the role is applied
  again, and both must be filled with the new values at the same owner and mode;
- the optional secrets: a run given empty contents leaves both files as they were;
- the refusals: with a secret file absent and its content not given, the run stops
  with its own code naming the input, and a stack file removed beforehand is still
  absent, so nothing was written;
- the image cases, with a stand-in for the `docker` command that answers the two reads:
  a given pin is used as given and `docker` is not called; with no image the one the
  stand-in reports is used, and the calls carry the project, service and one-off
  filters; a record that differs from the running image stops the run with
  `control_plane[image-drift]` naming both and writing nothing, while the same two with a pin
  given go on; a record with two `IMAGE=` lines stops it with
  `control_plane[image-record-duplicate]`, and a record that agrees with the running image is
  used with only the two reads asked; with no portal container the run stops with `control_plane[image-missing]`;
  with a running image that is a tag it stops with `control_plane[image-not-pinned]`;
- the mail sink reader's host side: the group and the account at their fixed ids, in the shared
  group, with no login shell; the sink directory (`root:mailsink`, `2770`); the token
  (`root:mailsink 0440`) in a journey directory that stays `root:root 0700`; and the unit file
  byte-equal to its source;
- the demo lifecycle worker's host side: the account at its fixed id, in the shared group, with no
  login shell; the two unit files byte-equal to their sources; the environment file and the estate
  file, the estate read from the repository and the drain list; and a run given a broker address with
  a space in it stopping with
  `control_plane[demo-lifecycle-broker-url]`, naming the input and not the value, and writing
  nothing. The secret copies are not exercised there: no original exists in the container;
- that no throwaway value, from any apply, appears in the run's log.

The module's tests run from the role's directory with the module on the path:
`PYTHONPATH=library python -m unittest discover -s tests/unit -p 'test_control_plane_preflight.py'`.
They use a fake Docker that answers from tables, files for memory and a function for disk, and
they run the real role under `ansible-playbook` in check mode to show that Nextcloud's project
name, or a volume of Nextcloud's in the Compose files, stops the run before its second task.
Each refusal is proven by sabotage (the test names the line to break).

`tests/unit/` reads `tasks/main.yml` and holds the structure the safety depends on:
every input refusal is before the first write, every task that runs Compose directly
is gated on a stack that is not yet deployed, the two reads of the running stack run in
check mode and change nothing, and no task uses the image as given.

`tests/unit/test_sink_reader.py` proves the reader's controls by sabotage, in the same run (the
check passes on the shipped files, then fails, naming its mechanism, on a copy with one mechanism
broken, and every sabotage asserts its change landed):

1. the token is never readable by a group other than `mailsink`, never group-writable, and its
   directory stays `root:root 0700`;
2. the reader publishes one port on one private address only: `-p 8305:8305`, `0.0.0.0:`, a second
   port, `-P` or a network turns it red;
3. the reader mounts the token file and the sink directory and nothing else, and holds no database
   address, signing key or mail login, by mount or by environment;
4. the unit is skipped, not failed, when the image lacks the program (`ExecCondition=` present,
   against the same program `ExecStart=` runs, with no network and no pull), and is tied to the
   stack's unit by `After=`, `PartOf=` and `WantedBy=`; each taken out turns it red.

The same file holds the account's fixed ids and the id-held refusal, the order of the tasks (after
the isolation policy), the handler's conditions, and that the unit restates the constants of
`vars/main.yml`. The helpers it shares are in `tests/unit/sink_support.py`.

`tests/unit/test_demo_lifecycle_worker.py` proves the worker's controls the same way:

1. the timer is held off when any one input is unset or any one file in the required list is
   missing, and a file left out of the list, a count that no longer needs every file, or inputs that
   no longer count turn it red;
2. the worker mounts the database address copy, the signing key, the estate file, the mail login
   copy, the sink directory and its state directory with the right write bits, publishes nothing, and
   never names an original; each mount added, removed or made writable turns it red;
3. each copy is owned by the worker's uid, group `root`, mode `0400`, made on the host with `no_log`
   and no diff, and only from an original that exists and holds a value; the sink group, group or
   world read, the reader's account as owner, a copy that prints or shows its content, a task that
   writes an original or the signing key, and a unit that mounts an original each turn it red;
4. the broker address is an `http` address of a private IPv4 address and nothing else: loopback
   addresses, names, public addresses, addresses outside the ranges, octets over 255, credentials,
   queries, fragments and each of space, quote, backslash, dollar sign and hash are refused, and a
   pattern that admits a loopback or a dollar sign turns the check red.

The same file holds the account's fixed ids and its id-held refusal, the input shapes, the
environment file's text, the estate file's sorted JSON, the task order and the handlers.

The container does not run Docker, so the bring-up tasks, the stack's health, the
reload and the isolation policy's effect on the firewall are not proven by this scenario.
The reload is proven elsewhere, against a real server:
`hetzner/provision/test_control_plane_hba_server.py` delivers the repository's
`pg_hba.conf` by temporary file and rename, as `copy` does, runs `files/reload_hba.sh` in a
real PostgreSQL at the stack's pinned image, and requires the server's answer for every
login and database to equal the one table. It is red with no reload, and on a Linux engine
with the old single-file mount. `tests/unit/` pins the task's place (after the wrapper,
after the delivery), its gate (`control_plane_start_units` and nothing else) and that no
command of the role can remove a container or a volume.

The scenario in `molecule/identity/` is the second shard: the same container with a stand-in `docker`
that answers the reconciler's one call (`files/fake_docker.py`) and a throwaway token. It proves the
first apply creates and the second reports `unchanged`; the token is a read-only mounted path in every
call and a canary of it is nowhere in the log; the identifiers file is `root:1000` `0640`; drift and a
failure are recorded by name, leave the identifiers as they were and do not stop a task after the role;
a play shaped like the host's (`molecule/identity/deferred.yml`) goes on to the later role and then ends
red with the plain message; the bracketed detail of a status line never reaches the log; changed
identifiers restart the portal and the console once and the same identifiers restart nothing; identifiers
that name no tenant are refused by name when the installed ones name one; a plan runs nothing and writes
nothing; a token open to others, a missing hostname and a switched-off role run nothing; and a scratch
directory left by a killed run is cleared.
`tests/unit/test_control_plane_identity.py` holds the file's order, its patterns and the constants it shares
with `control_plane_db`.

## Named limits

- **The copy before a sign-in version change is not run anywhere yet.** The unit tests read the tasks, the
  expressions and the refusals; no Docker, Molecule or host run has taken the copy, started the unit or held
  a start. The molecule scenario carries no copy case: it switches off the Docker reads the copy depends on,
  and a stand-in program would need those reads faked. The first real version change on `ops1` is the proof.
- **A sign-in container that was created by an earlier run and removed since is not seen by the held-start
  check.** The check reads the containers that exist after the start, and a container of this run that the
  deploy wrapper's rollback removed by recreating it is seen only through the rollback's own container.
- **Role order on `ops1`.** `control_plane_backup` is applied after `control_plane` in `ansible/playbooks/ops1.yml`.
  On a deployed host where the backup unit is not yet installed, a sign-in version change is refused
  (`control_plane[version-copy-missing]`) until that role has been applied once. The fix is an owner-merged
  playbook change that moves the backup role earlier.
- **The held start is the rescue's, not the wrapper's.** See "A held start, and the switch" above.

- **The reconciler is not exercised against a real sign-in service.** The scenario's stand-in prints the
  status lines the program prints and exits as it does. The first live apply is the proof, and what is
  seen there is the log's status lines, a second apply reporting `unchanged`, and the identifiers file.
- **Drift ends every later apply of the host red.** The reconciler runs on every apply and a drift is
  recorded and fails the play's last task, so each run is red until the drift is dealt with. The roles after
  this one are not held back. The ending is ops1's play's last task (`post_tasks`, one include of
  `playbooks/includes/fail_on_identity_problem.yml`, which the enrolment check holds to exactly that
  task). Any recorded identity problem, drift included, ends ops1's run red. No other host's play may
  carry `post_tasks`, so on any other host a recorded problem is only printed and the run ends green.
- **The restart is not exercised against a real engine.** The scenario's stand-in records the call. That
  `docker restart` picks up a replaced single file is Docker's documented behaviour for a bind mount, and
  the first live apply that changes the file is the proof.
- **A plan does not show the reconciler's changes once it is on.** By default the list is printed only while
  the reconciler is off ("What a plan shows").
- **The identity step of `control_plane_db` still exists** and duplicates this file's logic, because a
  role imports no role. A test holds the constants they share equal. Retiring the step is its own change.
- **The group is the reader's.** Any process on the host that runs as `mailsink` or as the reader's
  account can read the token file and the sink directory. Nothing else is put in the group.
- **The plan hides one diff.** The reader's unit carries `diff: false` (ANS-16, owner ruling,
  choice A) because one line matches the plan's secret scan. A change to it is seen in the commit,
  not in the plan.
- **The unit is not started in the test.** The scenario proves the file and its modes. That the
  reader answers on its port, that the skip works on an image without the program, that a stack
  restart starts it, and that the firewall refuses the port to every source but the edge are the
  first live run's proof. The systemd semantics above are from its manual, not observed here.
- **A pin without the program is silent.** The skip leaves no failed unit and no page; the
  dead-man alert for a reader that should run and does not is a separate change.
- **The sink directory is writable by the reader.** A compromised reader could plant a symlink in
  it; whether anything that reads the directory follows links is the application's code.

- **The worker's secrets are held in two places.** The copies make the database login address
  and the mail login readable by uid 10102, in a directory only root can enter. A change to an
  original reaches the worker at the next run of this role, not before, and a removed or emptied
  original leaves a stale copy until someone removes it by hand.
- **The signing key's owner is not checked.** If the work that provides it makes it root-only, the
  timer starts (the file exists) and every pass fails at its first read, every minute. The key must
  be owned by uid 10102 (see "Blocked on").
- **A plan shows the timer held off on a fresh host.** In check mode the role has not yet written the
  files whose existence starts the timer, so the plan shows "hold", and the apply starts it.
- **Nothing is removed when an input is cleared.** An input set back to empty stops the timer (the
  inputs are one of its conditions) but leaves the environment file and the estate file where they
  are.
- **The worker's unit is not started in the test.** That a pass runs, and that the timer starts it
  once the tunnel's address exists, are the first live run's proof.
- **The directory `/etc/branchleft/demo-lifecycle` is this role's.** The tunnel work that puts the
  signing key in it must create the directory the same way (`root:root 0700`) or the two will
  disagree.

- **The Docker bring-up is not exercised.** No container of the stack is started
  in the test, and the reads of the running stack are answered by a stand-in, so
  the real output of `docker inspect` is not seen. The first live run through the
  gated pull is the proof.
- **Check mode does not run the reload.** It is a `command` task, skipped like the others.
  A plan shows the copy of a changed `postgres/pg_hba.conf` and the removal of the old file,
  and not the reload that follows.
- **The single-file mount's stale inode only reproduces on a Linux engine.** Docker
  Desktop (macOS) showed the single-file mount updating, so the real-server test's
  old-shape control case runs on Linux (CI) and is skipped, with its reason, elsewhere.
- **Check mode does not run the deploy.** The compose commands and the deploy
  wrapper are `command` tasks that check mode skips; it shows the owner, group and mode
  corrections, the stack files and the isolation files only.
- **The host is the source of the image until a pin is given.** With no pin the role
  deploys whatever the portal container runs, so it cannot upgrade or roll back the
  image. A pin does. Where the record and the running image differ it refuses instead of
  choosing (`control_plane[image-drift]`); the owner's way out is to correct the record or give
  a pin.
- **The owner and mode of the secret files are corrected at each run, not
  continuously.** A file widened between two runs stays wider until the next run
  that reaches this role.
- **The absence of the exposure window is by construction, not observed.** The
  scenario proves the final owner, mode and content and the write-once rule. It
  cannot see the mode a file has for the moment a write takes, so it does not
  prove that no wider mode occurred.
- **The DOCKER-USER policy is not applied in the test.** The reconciler refuses
  on a host that is not an app host, and the test container has no DOCKER-USER
  chain.
- **The deploy wrapper and the unit template are not provided.** The role relies
  on them being present, as the runbook did.
- **Compose's state is not read back by Ansible.** `--wait` is the check; no task
  reads the container list after it.
- **The host reads of the preflight are not exercised against a real Docker.** The tests use a
  fake that answers the five commands; the real output of `docker inspect` with the module's
  format is first seen on the host. The container scenario runs with the bring-up off, so it
  runs the collision check and skips the host reads.
- **The comparison does not run if an earlier task failed.** A failed run has ended already, and
  its failure is the signal; Nextcloud's state after a failed run is read by hand.
- **The record is in the run's log, not on the host.** Nothing is written for it.
- **A memory refusal can stop every later role of the host.** Roles after this one in the play do
  not run when it fails. The running-stack floor is the margin for that, and the floors are
  constants in `vars/main.yml`, changed by a reviewed commit and not by a variable.

## The controller's socket (off until the one switch is on)

The switch is `control_plane_db_controller_enabled` in `control_plane_db` (read here as
`control_plane_controller_socket_enabled`). On, this role: makes `/var/lib/branchleft/control-plane-db-socket`
(owner uid 70, the database image's user; group `provisioning-controller`; mode 0710, so only that group can
search it), delivers `stack/controller/compose.override.yml` as `compose.override.yml` (it mounts that directory
into the database and adds it to `unix_socket_directories`), and renders the access rules from the stack's own
file plus `stack/controller/postgres/rule-controller.conf`, which adds exactly one rule: `local portal portal_controller_login scram-sha-256`.
The database still publishes no port and listens on no new address. Off, the stack's own files are delivered, a
host that has the override this role delivered has it removed (only that file, by checksum), and nothing is made.

Reach, compared: a loopback-published port would be reachable by every account on the host and, because the
connection reaches the server from the network's gateway address, would also let the seven portal logins and
the administrator's rule (`samenet`) be tried from the host; running the program on the compose network would
move a host program holding ssh keys into the stack. The socket is reachable by the one group, admits one login by
rule, and adds no address. The `local` rules for `postgres` and `look` are the same ones the database already has
and are open to that group's members as to anyone who can open the socket, each needing its own password.

The first apply that turns it on recreates the database container (its command line changes): a few seconds'
interruption of the portal and the console. The group must exist (the controller role makes the account), or the
role refuses by name before it changes anything.

## The provisioning API's socket (on while `control_plane_db_api_enabled` is true)

With the switch on, the database listens on a second Unix socket in `/var/lib/branchleft/control-plane-db-api-socket`
(owner uid 70, group 1000, mode 0710), mounted into the `db` service and, read-only, into the `provisioning`
service alone, which then reads the portal's register as `portal_provisioning_api_login` (`PROVISIONING_TENANT_SOURCE`
`database`, `tls` off, password by file). The compose override is one of three files in `stack/controller/`
(the controller's, the API's, both), chosen by the two switches and removed only when it is one of them. The
access rules are the stack's own file with one `local` rule for each login whose switch is on, rendered into the
one delivery task from `stack/controller/postgres/rule-*.conf`; a rule names one login, so adding one never
changes another's. Off, the stack's rules, compose files and unit are delivered as before, byte for byte.
A rule names a login, not a socket: the API's container could try the controller's login, and is stopped by its
password, which it does not hold. The container gets no more of the host than the directory: no network, no
capability, no write to it.

The directory and the password file are given to the numbers uid 1000 and gid 1000, the image's. While the
switch is on the role first asks the host who holds those numbers and refuses by name
(`control_plane[api-id-1000-held]`, nothing made) if an account or group other than those in
`control_plane_api_host_id_1000_allowed_names` (`deploy` on ops1 only, by the owner's decision of 30 Dec 2026, "Allow deploy"; the owner's to widen in `vars/main.yml`) does,
because that account could open the socket and read the password.
