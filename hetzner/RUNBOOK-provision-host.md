# Runbook — provisioning a newly created host

Run this immediately after the stack that creates a host first applies, and
re-run it any time `provision/` changes. Until it has run, the host is
running the four packages cloud-init installed and nothing else: **no
`fail2ban`, no unattended security upgrades, no Docker, and no deploy
wrapper**, with SSH on the public interface. Treat the gap between creation
and this runbook as the exposure it is, and close it in the same session.

The first run is by hand: the deploy account this installs does not exist until
it has run, so the first run cannot come from the deploy path it bootstraps.

**A host with no public address needs the estate's egress path to exist first,
and to have existed before the host was created.** "The estate's egress path"
below is the whole of that, and it is a precondition for this runbook rather
than a step inside it.

## What each script does

| Script                          | Effect                                                                                                                                                                                                              |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `00-harden-ssh.sh`              | Reasserts the key-only SSH drop-in, then fails the run if `sshd -T` shows another drop-in outranking it                                                                                                             |
| `05-configure-host-egress.sh`   | Installs the private-host-egress reconciler and the unit that reasserts it at boot, then runs it once. A no-op on any host with a public interface                                                                  |
| `10-harden-updates-fail2ban.sh` | Installs and enables `unattended-upgrades` and `fail2ban`, with an SSH jail this repo owns                                                                                                                          |
| `20-install-docker.sh`          | Installs Docker CE from Docker's apt repo, and reconciles the signing key and apt source on every run                                                                                                               |
| `30-install-deploy-tooling.sh`  | Installs `branchleft-compose@.service` and `/usr/local/sbin/branchleft-deploy`, and verifies the sudoers drop-in parses. **Not run on a host in "Deploy tooling" below**, where the `deploy_tooling` role does this |
| `nat-gateway.sh`                | **Gateway host only.** Installs the NAT reconciler and its boot unit, then runs it once. On edge1 the `egress_nat` role does this (step 2)                                                                          |
| `app-host-isolation.sh`         | **App hosts only.** Installs the `DOCKER-USER` isolation-policy reconciler and the unit that reasserts it at boot, then runs it once                                                                                |
| `provision_deploy_slot.py`      | **Per stack, not per host.** Grants one keypair a forced command reaching one stack, and renders `authorized_keys` from its own register                                                                            |

`run-all.sh` runs the first five in order. Every one of them is idempotent:
re-running the set is a no-op on a host that is already correct, which is what
makes this the right response to "I am not sure whether that host is current".
Do not run `run-all.sh` on a host listed in "Deploy tooling" below: its step 30
is a second writer of the files the role owns, and the role README says so.

`/root/platform-provision` on a host is a staging directory: a copy of
`hetzner/provision/` there changes nothing live. A script takes effect only when
it is run, so `branchleft-deploy` on a host is as current as the last run of
`30-install-deploy-tooling.sh` (or of the `deploy_tooling` role that installs
the same file), whatever the staging directory holds. A host can
be current for one script and stale for another, so ask which script's installed
file differs, not whether the host is stale.

`05-configure-host-egress.sh` and `app-host-isolation.sh` end with a
`systemctl restart` of their unit, so what the reconciler prints (a `no-op`
line, the rules it inserted) goes to the journal and not to the installer's
output, which shows only its own `wrote`, `no-op` and `done` lines. The
installers run under `set -euo pipefail`, so a failed restart stops them before
`done`: a `done` line is the success signal. Read the reconciler's lines with
`journalctl -u <unit> --no-pager -n 20`.

`nat-gateway.sh` is deliberately outside `run-all.sh`. Exactly one host in the
estate is the gateway, and the script refuses to run anywhere the estate's
egress could not work from. On edge1, the gateway, the `egress_nat` role
delivers the same reconciler and unit through the gated pull (step 2), so nobody
runs the script there by hand; the script stays as code.

`app-host-isolation.sh` is deliberately outside `run-all.sh` too, for the
matching reason: it is scoped to app hosts, and its reconciler
(`branchleft_docker_user_policy.sh`) refuses to run on the gateway rather than
relying on nobody ever pointing it there. See "6. Confine tenant containers on
each app host" below.

## Deploy tooling: delivered by the gated apply

The deploy wrapper (`/usr/local/sbin/branchleft-deploy`), the compose template
unit and the sudoers check are installed by the `deploy_tooling` role
(`ansible/roles/deploy_tooling/README.md`) through the gated release on each host
below. No step in this runbook installs them there.

| Host    | Class      | Delivered by                                                                                                                                                                                                |
| ------- | ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| edge1   | `gateway`  | `ansible/playbooks/edge1.yml`                                                                                                                                                                               |
| edget   | `internal` | `ansible/playbooks/edget.yml`                                                                                                                                                                               |
| db1     | `internal` | `ansible/playbooks/db1.yml`                                                                                                                                                                                 |
| dbt1    | `internal` | `ansible/playbooks/dbt1.yml`                                                                                                                                                                                |
| appt1   | `internal` | `ansible/playbooks/appt1.yml`                                                                                                                                                                               |
| ops1    | `internal` | `ansible/playbooks/ops1.yml`. Its firewall policy is installed by the control plane, not by this role.                                                                                                      |
| app1    | `app`      | `ansible/playbooks/app1.yml`, including the DOCKER-USER policy (section 6)                                                                                                                                  |
| micros1 | `internal` | `ansible/playbooks/micros1.yml`, but not enrolled for the gated apply yet. The hand step stays until its first gated run shows `deploy_tooling` applied.                                                    |
| mx1     | none       | `ansible/playbooks/mx1.yml`, gated pull. No `deploy_tooling` role and no wrapper: no CI stack deploy reaches it, so no deploy-tooling step.                                                                 |
| demo1   | none       | `ansible/playbooks/demo1.yml`, the push route (`release.yml` `push-playbook`: a git bundle through edge1). No `deploy_tooling` role; nothing on demo1 calls `branchleft-deploy`, so no deploy-tooling step. |

**How to see it was delivered.** The gated run on `main` shows the host in its
apply job as applied or unchanged, and a second run of the same commit reports
zero changes. On the host, `systemctl cat branchleft-compose@.service` prints the
unit, and `test -x /usr/local/sbin/branchleft-deploy` succeeds.

**Still by hand, until the host is delivered.** any host whose playbook lists
`deploy_tooling` but is not yet enrolled and has no row above (micros1 today) keeps the hand step: run
`30-install-deploy-tooling.sh` as in "Run the whole set", or step 3 of "Granting a
stack its own deploy slot". The hand step ends for that host when the gated run
shows the host with `deploy_tooling` applied, and a second run reports zero
changes. Then add the host to the table above in the same change. A host whose playbook
does not list `deploy_tooling` and that no CI stack deploy reaches (mx1, demo1) has
no deploy-tooling step at all; its row says so.

The policy program on an app host is not a hand step on any host in the table.
`app-host-isolation.sh` stays only for an app host whose playbook does not list
the role.

## The estate's egress path

A host created with `publicNetworking: false` has no public interface, so its
only route off the subnet is the private network's own gateway. Nothing is
routed there until the network stack declares a default route, and nothing
forwards at the far end until one host has been provisioned as the gateway.
Both halves are `branchLeft/shared-infra`'s: the route is in
`hetzner/network.ts`, the forwarding is the NAT reconciler
(`provision/branchleft_nat.sh`), which the `egress_nat` role delivers to edge1.

**Both have to be live before the private-only host is created**, not merely
before this runbook is run against it. Cloud-init installs `ca-certificates`,
`curl` and `gnupg` at first boot, and `20-install-docker.sh` calls `curl` — a
host that booted without egress is missing all three, and re-running these
scripts is not on its own enough to repair that.

The gateway is `edge1`, at `10.20.1.10`, which is the address the route names.
It is the only host in the estate that already terminates public traffic, so
it is the only one whose forwarding adds no exposure that did not exist.

**A third precondition sits on the private-only host itself.** Hetzner's DHCP
delivers the subnet route (`10.20.0.0/16 via <gateway>`) and the metadata
route, but never a default route and no resolver at all — the network and
gateway halves above only give the _network_ a path out; nothing tells the
host to use it. `05-configure-host-egress.sh` (part of `run-all.sh`) and the
matching `bootcmd` entries in `hetzner-host`'s cloud-init are that third
half: the script installs a reconciler and a boot-time unit that derive the
gateway from the host's own routing table and keep the default route and the
Hetzner-recursor resolver config (`185.12.64.1` / `185.12.64.2`) true across
every reboot.

Cloud-init covers the gap before `run-all.sh` has ever run — but only from
`bootcmd`, not `runcmd`. `runcmd`'s own module merely writes its command list
to disk during cloud-init's config stage; the script it writes is not
executed until `scripts-user`, near the end of the _later_ final stage, and
`package_update`/`packages` install from a module at the _start_ of that
same final stage. A `runcmd` entry would still run after package
installation had already failed. `bootcmd` is the one placement early enough
— it runs in cloud-init's first (init) stage, ahead of both — and, because it
re-runs on every boot rather than once, it also covers every reboot between
first boot and `run-all.sh` actually taking over the same job permanently.

Verify it on a host that has already had `run-all.sh` run — this has no
public address of its own, so it needs the same gateway jump as every other
command reaching it.
Neither address is typed in: each comes from a lookup run once, in the same
session, ahead of the command that consumes it.

**Select the hcloud project first.** The lookups below ask hcloud, so its active context
must be the one for the project that holds the server. Which of your contexts that is
is not recorded here. List them, read the name, then select it, each as its own paste:

```bash
hcloud context list
```

```bash
read -r HCLOUD_CONTEXT
```

```bash
hcloud context use "${HCLOUD_CONTEXT}"
```

```bash
EDGE1_IPV4=$(hcloud server ip edge1)
HOST_PRIVATE_IP=$(hcloud server describe db1 -o format='{{(index .PrivateNet 0).IP}}')   # the host being checked; substitute ops1 for the other private-only host
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@"$HOST_PRIVATE_IP" '
  ip route show default
  systemctl is-enabled branchleft-host-egress.service
  cat /etc/resolvconf/resolv.conf.d/head
'
```

Expect a `default` line via the private gateway, `enabled`, and the two
Hetzner nameservers. `ip route show default` exits 0 and prints nothing when the
host has no default route, so an empty first line is the failure, not a swallowed
error. A host created before this fix existed, and not yet
re-provisioned with it, loses the route on every reboot until `run-all.sh` is
re-run; the immediate one-line repair, run on the host itself, derives the
gateway the same way the reconciler does rather than restating an address
that is only true for one host today — and fails closed the same way too,
rather than guessing among more than one candidate route:

```bash
GW=$(ip -4 route show | awk '$1 != "default" && $1 != "169.254.169.254" && /via/{c++; for(i=1;i<=NF;i++) if($i=="via") g=$(i+1)} END{if(c==1) print g}'); [ -n "$GW" ] && ip route replace default via "$GW" || echo "no single candidate route found, not applying anything" >&2
```

**A genuinely first boot can hit this too, not only a pre-fix host.**
`ops1` (created as `nextcloud1`) had this fix already in place and still had no
default route the first time `run-all.sh`'s own egress check ran against it
(`getent hosts deb.debian.org` failed with no output at all — a chained `&&`
check prints nothing on the first failure, which reads as a hung command
rather than a diagnosable one; unchain the checks when this happens, so each
one's result is visible). The resolver file was already correct — only the
route was missing. `bootcmd` and the private interface's own DHCP lease are
both racing to be ready in cloud-init's very first stage, and on a
private-only host there is nothing else to wait on that would order them.
The repair is the same one-line fix above; there is nothing to detect this in
advance, only to check for it (the `ip route show default` step) and correct
it before it wastes time downstream, where a missing route on a private-only
host presents as a broken package mirror.

### 1. Apply the route

Steady-state applies for `hetzner/` happen in CI on merge to `main`
(`.github/workflows/ci.yml`); the hand-run shape below is for first-time
provisioning, run by the platform owner from a checkout of `main` that
already contains the route.

Four values have to be in the environment before any command that reads
state: the Object Storage credential for the backend `Pulumi.yaml` pins, and
the stack passphrase. `RUNBOOK-new-stack.md` §1 and §3 are the authority for
both, and for why each is supplied the way it is. The shape is repeated here
rather than cross-referenced alone, because a step whose first command needs
another file is a step nobody completes in one pass.

`read -rs "VAR?prompt"` and not `read -rs -p`: this runs under zsh, where `-p`
reads from a coprocess instead of prompting, and every command downstream then
succeeds against an empty value.

Each read is followed by a non-empty check, and **the check gates the command
that consumes the value rather than trying to abort the block.** That is the
only construct that works here. This is pasted into an interactive shell, so
nothing can stop the lines already in the paste buffer from running: `exit`
would close the terminal, and `return` at an interactive top level sets a
status and carries on. What can be made safe is each step individually — an
empty value writes no file and exports no variable, so the next command fails
for the reason that is true instead of inheriting a bad value.

```bash
cd ~/branchLeft/shared-infra/hetzner

export AWS_REGION=hel1
read -rs "AWS_ACCESS_KEY_ID?Object Storage access key: "; echo
read -rs "AWS_SECRET_ACCESS_KEY?Object Storage secret:     "; echo
if [ -n "$AWS_ACCESS_KEY_ID" ] && [ -n "$AWS_SECRET_ACCESS_KEY" ]; then
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
else
    echo "empty Object Storage credential: nothing exported, run this block again" >&2
fi

umask 077
read -rs "PASSPHRASE?Stack passphrase: "; echo
if [ -n "$PASSPHRASE" ]; then
    install -m 600 /dev/null ~/.pulumi-passphrase-tmp
    printf '%s' "$PASSPHRASE" > ~/.pulumi-passphrase-tmp
    export PULUMI_CONFIG_PASSPHRASE_FILE=~/.pulumi-passphrase-tmp
else
    echo "empty passphrase: no file written, PULUMI_CONFIG_PASSPHRASE_FILE not set" >&2
fi
unset PASSPHRASE

pulumi stack select production
pulumi stack export --file /tmp/hetzner-network.json
SALT=$(jq -r '.deployment.secrets_providers.state.salt' /tmp/hetzner-network.json)   # needs jq: brew install jq
rm /tmp/hetzner-network.json
printf '\nencryptionsalt: %s\n' "$SALT" >> Pulumi.production.yaml
pulumi config set --secret hcloud:token
pulumi preview --diff
pulumi up
```

The passphrase is the check worth having. Pulumi's passphrase provider does
not distinguish an empty value from an unset one, so a zero-byte file is
accepted as a valid passphrase and the run then fails unwrapping the stack's
data key — an error that names the key, not the passphrase, and sends whoever
debugs it at the stack's secrets rather than at the prompt they fumbled. The
tenant infrastructure CI guards the same thing for the same stated reason.

An empty Object Storage credential is milder but easier to misread: it is a 403. Not exporting it does mean the AWS SDK falls back to any unrelated
profile on the workstation, which `RUNBOOK-new-stack.md` §1 warns about — so
the message says run the block again rather than carry on, and
`pulumi whoami --verbose` is the way to tell which credential is in play.

A 403 from the first `pulumi` command is the credential block above, not a
wrong bucket. `Pulumi.yaml`'s own comment is explicit that a location or
credential mismatch here "reads as a credential problem and sends you to the
wrong place entirely" — check `pulumi whoami --verbose` before believing
anything else about it.

Expect exactly one create, `platform-internet-egress`, and no change to the
network or the subnet. Anything proposing to replace either is a stop — both
are `protect: true`, and a route is additive to both.

Then tear the session down. The `cd` is repeated rather than assumed: a
`git checkout` of a relative path from the wrong directory fails or silently
matches nothing, and what it would have reverted is a passphrase verifier and
a token ciphertext left sitting in the working tree.

```bash
cd ~/branchLeft/shared-infra/hetzner
git checkout -- Pulumi.production.yaml
rm -f ~/.pulumi-passphrase-tmp
unset PULUMI_CONFIG_PASSPHRASE_FILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION
git status --porcelain Pulumi.production.yaml
```

**The last line must print nothing.** Any output means the file still differs
from `main`, which means the checkout did not take and the appended salt and
token ciphertext are still there. `git status` rather than grepping for
`encryptionsalt`: the committed file's own comments discuss that key at
length, so a grep matches whether or not a real value was appended.

None of those lines is optional. The two the recipe appends to
`Pulumi.production.yaml` are a stack passphrase verifier and a token
ciphertext, and neither may be committed.

### 2. Make the gateway forward

Nothing is run by hand for the forwarding itself. Two roles deliver it, in this order.
The `edge_firewall` role loads edge1's own nftables tables (the input filter and the
estate's masquerade), sets forwarding, masks `nftables.service`, and removes the
`iptables` masquerade rule the reconciler wrote, only after its own table is confirmed.
Then the `egress_nat` role, with `egress_nat_gateway_enabled` on (a value the owner-only
checks pin to the two gateways alone, since a second gateway on one network would loop its
egress), installs the NAT reconciler and its unit from `hetzner/provision`, runs it, and
puts the previous files back if the run fails. The reconciler reads the firewall role's
table: finding the masquerade there it inserts only the two `DOCKER-USER` forwarding
accepts, and it refuses to run (so the apply fails) if forwarding is off. A host with no
such table gets the `iptables` masquerade from the reconciler, as before. The route to the host is
the gated release run (`release.yml`: the plan, the owner's approval of a held host, then the
apply); wait for that run to finish on edge1 before step 3, and before any
private-only host is created.

A freshly created or rebuilt edge1 first gets the gated pull from a one-time root
bootstrap that the owner runs by hand, as described in
[ansible/roles/ansible_runtime/README.md](../ansible/roles/ansible_runtime/README.md)
("How it is delivered"). That README says the command is in the owner's edge1
runbook; no runbook in this repository carries it, so the owner supplies it, and
nothing on edge1 is gated until that bootstrap has run.

From the repository root, not from `hetzner/` — the paths below are
repo-root-relative, and step 1 left the shell one directory down. Set
`edge1`'s address once, from a lookup rather than a literal — every command
in steps 2 through 6 below reuses it; re-set it first if you return to one of
those steps independently, later:

```bash
cd ~/branchLeft/shared-infra
EDGE1_IPV4=$(hcloud server ip edge1)
```

A second apply does not put back a rule that was lost while the unit stays active.
The one such case is a Docker reinstall: the rules live in netfilter, and the chain
they are inserted into is one Docker owns. After a Docker reinstall, run the reconciler
again by restarting its unit, then repeat step 3:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" 'systemctl restart branchleft-nat.service'
```

The steps below that copy `hetzner/provision/` to a host with `scp -r` share two
details. The trailing `/.` on the `scp` source is load-bearing: without it, `scp -r`
copies the directory _inside_ the destination once the destination already
exists, nesting a stale copy under a fresh one on any re-run. The destination
itself must carry **no** trailing slash — `scp` in SFTP mode fails outright on
a destination with one if the destination does not yet exist, which is
exactly the first-provision case.

`scp -r` has no exclude flag, so every `__pycache__/` this workstation's own
test runs left under `hetzner/provision/` travels in the same copy — a `.pyc`
built by whichever Python happens to be on the workstation, for a host that
may run a different one. CPython recompiles on a source size/mtime mismatch
rather than trusting a foreign `.pyc`, so this is not a live defect, but a
stray bytecode file is still confusing to find mid-incident and has no
business being the host's copy of anything the repository doesn't itself
contain. The `find … -prune -exec rm -rf` in each of those commands runs before
anything else on the host reads the directory.

### 3. Confirm the gateway is forwarding

`$EDGE1_IPV4` is set under step 2 above; re-set it first if you are entering
here independently.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  set -e
  test "$(sysctl -n net.ipv4.ip_forward)" = 1
  { nft list table ip branchleft_edge_nat 2>/dev/null || true; iptables -t nat -S POSTROUTING; } | grep -E -- "-s 10.20.1.0/24 .*-j MASQUERADE|ip saddr 10.20.1.0/24 oifname .+ masquerade"
  iptables -t filter -S DOCKER-USER | grep -- "-s 10.20.1.0/24 .*-j ACCEPT"
  iptables -t filter -S DOCKER-USER | grep -E -- "-d 10.20.1.0/24 .*ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT"
  systemctl is-enabled branchleft-nat.service
  systemctl is-enabled branchleft-firewall.service
  test "$(systemctl is-enabled nftables.service)" = masked
  echo "gateway ok"
'
```

Expect three rule lines, two `enabled` lines, and `gateway ok`. It exits non-zero on the
first thing that is missing, and the output stops there — so the last line
printed is the check that passed, and the one after it is what to fix.

**All three rules are checked, not just the masquerade, and that is the point
of this block.** The masquerade is in the `edge_firewall` role's own nftables table
(on a host without that role, an `iptables` rule in the `nat` table, which is why the
first check reads both), and Docker owns neither, so it survives almost everything.
`iptables -t nat -S POSTROUTING` alone shows only the `iptables` home and would call a
healthy edge1 broken. The two rules that carry the actual
permission are the filter-chain accepts, and they live in `DOCKER-USER` — a
chain Docker does own, and which `iptables -F`, a `firewall-cmd --reload` or a
change of firewall backend removes on its own. With those gone, the masquerade
still present and the `FORWARD` policy still `DROP`, the estate has **zero
egress** while a masquerade-only check reports success.

`test` rather than reading the `sysctl` output: `sysctl -n` exits 0 whether it
prints `0` or `1`, so a chained `&&` proves only that the command ran.

The return-path rule matches either `ctstate` ordering: `iptables -S` renders
the bitmask `branchleft_nat.sh` sets as `RELATED,ESTABLISHED`, not the order
the script passed it in, and nothing here should depend on which order a given
`iptables` build chooses.

On a gateway with no Docker installed the two filter rules are in `FORWARD`
instead — substitute the chain name. Neither is true of `edge1`, which runs
the Caddy and CrowdSec stack.

A missing `enabled` is the failure that only shows up at the next reboot, when
the estate silently loses its egress.

The three rule checks above only prove the rules are present now, not that
anything caused them to be re-asserted. Docker never flushes `DOCKER-USER`
across a restart, and the masquerade rule lives in the `nat` table, which
Docker does not own at all -- so on a host that is already correctly
configured, all three rules survive a `docker.service` restart whether or
not `PartOf=docker.service` actually reran the reconciler. Proving that needs
a second signal: `branchleft-nat.service`'s own activation timestamp,
captured before and after the restart. Prove both, once, after provisioning:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$EDGE1_IPV4" '
  set -e
  BEFORE="$(systemctl show -p ActiveEnterTimestamp --value branchleft-nat.service)"
  systemctl restart docker.service
  AFTER="$(systemctl show -p ActiveEnterTimestamp --value branchleft-nat.service)"
  test "$BEFORE" != "$AFTER"
  { nft list table ip branchleft_edge_nat 2>/dev/null || true; iptables -t nat -S POSTROUTING; } | grep -E -- "-s 10.20.1.0/24 .*-j MASQUERADE|ip saddr 10.20.1.0/24 oifname .+ masquerade"
  iptables -t filter -S DOCKER-USER | grep -- "-s 10.20.1.0/24 .*-j ACCEPT"
  iptables -t filter -S DOCKER-USER | grep -E -- "-d 10.20.1.0/24 .*ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT"
  echo "gateway survives a docker restart, reconciler reran at $AFTER"
'
```

The timestamp check runs first and is the one that actually exercises
`PartOf=docker.service`: if it never fired, `branchleft-nat.service` was
never restarted, `$BEFORE` and `$AFTER` are identical, and the command stops
there -- before the three rule checks get a chance to pass for the wrong
reason. Those still run afterward, on the same exit-on-first-miss shape as
the boot-time check above, because a reconciler that reran and still left a
rule missing is a different failure worth telling apart from one that never
ran at all. A command that hangs instead of returning means the restart
wedged rather than completed; `systemctl status branchleft-nat.service
docker.service` on the host is the first thing to read.

### 4. Install the systemd cgroup drop-ins

The base sequence above installs `branchleft-compose@.service`, the shared
template every stack's compose unit instantiates, but no per-stack override.
Overrides are committed beside the stack that needs one, under
`hetzner/*/systemd/`, and each is installed by the role that owns its stack:
`edge_stack` installs the edge drop-in and `monitoring_stack` the monitoring
drop-in. The edge1 playbook runs both roles on each gated apply, so this step
has no command of its own. Until that gated apply has run on a freshly rebuilt
host, the host has the template and no override.

`edge1` carries the edge and monitoring drop-ins; `ops1` carries the Nextcloud
drop-in (`hetzner/nextcloud1/systemd/`).
Neither edge1 drop-in takes effect until its unit next starts or restarts: see
`RUNBOOK-monitoring.md` step 6 (`edge`) and step 7a (`monitoring`).

### 5. Provision a host that has no public address

Reached through the gateway, over the private network — no firewall rule
filters private traffic, so nothing had to be opened for this. `$EDGE1_IPV4`
is set under step 2 above; re-set it first if you are entering here
independently.

```bash
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
HOST_PRIVATE_IP=$(hcloud server describe db1 -o format='{{(index .PrivateNet 0).IP}}')   # the host being provisioned; substitute ops1 for the other private-only host
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@"$HOST_PRIVATE_IP" '
  getent hosts deb.debian.org &&
  curl -fsS -o /dev/null https://download.docker.com/linux/debian/gpg &&
  echo "egress ok"
'
```

`ProxyCommand` rather than `-J`: the identity given with `-i` applies to the
target connection only, and the jump host needs the same key. Both hosts carry
the platform owner's key on `root`, so one `-i` in each half of the command is
all it takes.

Run that check **before** the provisioning set, not after. `egress ok` is the
proof that step 1 and step 2 both took; without it every failure downstream
presents as a broken package mirror.

Then the same two commands as "Run the whole set" below, with the jump added,
from the repository root:

```bash
cd ~/branchLeft/shared-infra
scp -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" -r hetzner/provision/. root@"$HOST_PRIVATE_IP":/root/platform-provision
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@"$HOST_PRIVATE_IP" 'find /root/platform-provision -type d -name __pycache__ -prune -exec rm -rf {} + && chmod +x /root/platform-provision/*.sh /root/platform-provision/*.py && /root/platform-provision/run-all.sh'
```

That `scp -r` copies the whole of `provision/` — `nat-gateway.sh`,
`branchleft_nat.sh` and its unit file, and `app-host-isolation.sh`,
`branchleft_docker_user_policy.sh` and its unit file, all included. None of
the six are touched by `run-all.sh`; `nat-gateway.sh` must never be run on
this host (a second gateway masquerading the subnet builds a path nothing
routes to), and `app-host-isolation.sh` is the next step below if this host
is an app host.

### A second network, a second gateway

The tenants project has its own network (a network does not span hcloud
projects), so it has its own gateway: `edge-t`, declared in
`hetzner/tenants.ts` with the route that names it, and delivered the NAT
reconciler by the `egress_nat` role as the Ansible host `edget`. One gateway
per network is the rule, not one in the estate: a second gateway on the same
network loops that network's egress. The same ordering applies as for edge1 —
the route and the forwarding must be live before a private-only host in that
project is created. The proof that the forwarding holds with Docker running on
`edge-t` is scripted, from a network
namespace on `edge-t` itself, which costs nothing: `tenants/RUNBOOK-edget-gateway-proof.md`
runs it, with the red case (the masquerade deleted, then restored) and the SSH
refusal probe.

### What this does not solve

The gateway is a single point of failure for every private host's outbound
traffic, including the security updates `unattended-upgrades` fetches for the
life of the host. An `edge1` that is down or wedged is an estate whose private
hosts stop being patched, and nothing reports that today — the failure is
silent until someone looks. Monitoring it belongs with the monitoring host.

### 6. Confine tenant containers on each app host

A tenant container's published port makes it reachable from `edge1` and from
a Prometheus scrape, and `DOCKER-USER` — the chain Docker inserts its own
per-container rules ahead of — sees every packet a container forwards, not
only the ones a rule was written for. Left alone, that chain has no rule
narrower than "forward it", so a tenant container can also reach `db1`'s
non-MySQL sockets, `edge1`'s metrics and CrowdSec local API on `10.20.1.10`,
the monitoring host, and the Hetzner metadata service at `169.254.169.254`.
`app-host-isolation.sh` closes that down to the one destination a Ghost
tenant legitimately opens, `db1:3306`.

**Not every app host is a Ghost tenant, and the reconciler tells the
difference itself.** On `ops1` the control plane installs this policy, not a
hand run (see "Deploy tooling"). Where the script runs by hand, it is the same
script unchanged, and
`branchleft_docker_user_policy.sh` recognises its own address
(`10.20.1.50`, `NO_DB_EXCEPTION_ADDRESSES`'s default) the same way it
recognises `edge1`'s below, and skips the `db1:3306` exception for it —
`ops1` gets the two drops and the conntrack accept with no carve-out
at all, rather than a copy of app1's allow-list pointed at a database it
has no legitimate reason to reach. This has to be self-identification
rather than an argument or an environment variable passed to this step:
`branchleft-docker-user-policy.service` carries no `Environment=` line, so
whatever this script decides on a one-off manual run here is not what it
decides again at the next boot unless the script itself can re-derive it.

**`ops1` also gets a source rule on its published control-plane ports.** The
same self-identification adds, on `ops1` only, a drop of every new connection
to ports 8300, 8301, 8302, 8303, 8304 and 8305 from any source but `edge1`, matched on the
original destination because a published port is a DNAT.
Port 8300 is the sign-in service's private listener, which the edge proxies to;
8301 and 8302 are the portal and the console, 8303 the status page, 8304 the front door and
8305 the test mail sink reader (the edge proxies `POST /test-mail/read` to it).

**App hosts only, and the reconciler enforces that itself.** `edge1` is the
estate's NAT gateway: it forwards every private-only host's own internet
egress, and it originates its own reverse-proxy connections into the subnet.
`DOCKER-USER` matches on destination address alone, not on which host wrote
the rule, so if this policy ever landed on `edge1` it would cut its own path
to every app host and to `db1` — the outage this runbook exists to prevent,
not merely document. **"Holds a public interface" is not the guard**, even
though it might look like the obvious one: `app1` is also created with
`publicNetworking: true`, deliberately
(`ghost-platform/infra/hosts/index.ts`), so that GitHub-hosted CI runners can
reach it over SSH to deploy — a host with no public address cannot be
reached by a runner at all. `branchleft_docker_user_policy.sh` instead
refuses to run on whichever host holds `10.20.1.10`, the address
`hetzner-host/addressPlan.ts` assigns to `edge1` alone and the one this
runbook's own gateway steps above already name it by.

**Rule order is the other way this goes wrong, and it is silent in the
opposite direction: not a refusal, an outage.** `DOCKER-USER` sits in
`filter/FORWARD` and matches **post-DNAT** addresses. A published port is a
DNAT, so an inbound flow (`edge1` → a tenant's Ghost; a scrape → a tenant's
metrics port) is forwarded, and its **reply** leaves the container with `dst`
inside `10.20.1.0/24` — matched exactly by a bare deny toward that subnet. The
reconciler installs `-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`
ahead of the drop for exactly this reason; reversing that order is an outage
of every tenant site on the host, not a tightening.

**Scope limit, stated here rather than only in the script.** `DOCKER-USER`
only sees _forwarded_ traffic. A container reaching the app host's **own**
private address (`10.20.1.100`, say) is delivered locally via `INPUT`, which
this chain never sees — so this policy does not bound container → its own
host, including the co-located website container's published port. Bounding
that needs an `INPUT` rule with a different blast radius and is out of scope
here. Traffic to `169.254.169.254` _is_ forwarded, so that half of the drop
is real.

Nothing is run by hand for this step on `app1`. The `deploy_tooling` role
(`ansible/roles/deploy_tooling/README.md`) installs the policy program and its unit,
enables the unit and applies the policy, through the gated delivery; `app1`'s playbook
lists the role with class `app`. A change to the policy reaches `app1` the same way. The
installer `app-host-isolation.sh` is no longer the route for `app1`. An app host whose
playbook does not list the role is not covered by it yet, and its isolation is still
a hand step; that host keeps the hand step until its playbook lists the role.

Confirm it:

```bash
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@10.20.1.100 '
  set -e
  iptables -t filter -S DOCKER-USER | grep -E -- "-m conntrack --ctstate (ESTABLISHED,RELATED|RELATED,ESTABLISHED) -j ACCEPT"
  iptables -t filter -S DOCKER-USER | grep -- "-d 10.20.1.20/32 -p tcp -m tcp --dport 3306 -j ACCEPT"
  iptables -t filter -S DOCKER-USER | grep -- "-d 10.20.1.0/24 -j DROP"
  iptables -t filter -S DOCKER-USER | grep -- "-d 169.254.169.254/32 -j DROP"
  systemctl is-enabled branchleft-docker-user-policy.service
  echo "app-host isolation ok"
'
```

Expect four rule lines, `enabled`, and `app-host isolation ok`. The conntrack
check matches either bitmask ordering: `iptables -S` renders the state set
`branchleft_docker_user_policy.sh` passes as `RELATED,ESTABLISHED`, not the
order the script gives it in — the same normalisation §3's gateway check
above already accounts for.

**Prove the mail spool's bridge is refused, with containers.** The rule counts
above show the rules are present; this shows they bite.
`hetzner/scripts/probe-app1-mailspool.py` is one Python file, run as root on the
app host and fed on stdin, so it leaves no copy. It starts two containers from
an image already on the host and removes them on every exit, saying so:

- a control on Docker's default bridge, which must connect to the internet
  (Quad9's resolver on TCP 53; `--target IPV4:PORT` changes it). If it cannot,
  the run is `INCONCLUSIVE` and proves nothing.
- a container on `br-mailspool`, which must get **no answer at all** from that
  address and from `db1:3306`. The forward rule is a `DROP`, so a timeout is the
  only reading that fits; a connection, or a refusal, is `RED`. Each blocked case
  also needs the spool forward drop's packet counter to rise across the attempt,
  which shows the rule, and nothing else, did the dropping.

It refuses (exit 2, nothing started) unless the host is `app1`, `app2` or `app3`
holding its own private address and none of the estate's other hosts', and both
`iptables` and `ip6tables` carry the three spool rules once each (plus, for
`iptables`, the `db1:3306` accept the forward drop must outrank). It also refuses
if `br-mailspool` already exists: the probe makes its own Docker network on that
bridge name, because the spool is not delivered to an app host yet, and it never
touches a network that is the spool's. Run it before the spool is delivered, or
not at all on that host. It never pulls an image, mounts nothing, publishes no
port, drops every capability, and writes no firewall rule. The probe's network
keeps Docker's masquerade, unlike the spool's, so a missing rule would let the
connection through instead of hiding behind a missing return path. The rule
matches on the interface name alone, so the result carries over.

List what the host runs and holds, read-only. Pick an image that has `node` on
its path; the website's image, from the `docker ps` half of the output, is the simplest:

```bash
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@10.20.1.100 "docker ps --format '{{.Names}} {{.Image}}'; docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}'"
```

Paste the image as listed (`name@sha256:...`, `name:tag` or the ID), then run the
proof from your checkout. It takes about 15 seconds, and the last line is the
exit code:

```bash
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
read -r IMG
git -C "$HOME/branchLeft/shared-infra" fetch --quiet origin main
git -C "$HOME/branchLeft/shared-infra" show origin/main:hetzner/scripts/probe-app1-mailspool.py | ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@10.20.1.100 python3 - --image "$IMG"; echo "exit=$?"
```

Expect, with the run's own names and counts:

```text
probe-app1-mailspool: <UTC time> on app1, image <IMG>, internet target 9.9.9.9:53, subnet target 10.20.1.20:3306, containers zz-probe-mailspool-<hex> and zz-probe-mailspool-<hex>-control
GREEN spool-rules-present [live]: iptables and ip6tables each carry ...
GREEN control-default-bridge-internet-reachable [live]: a container on the default bridge connected to 9.9.9.9:53
INFO control-default-bridge-subnet-reachable [live]: 10.20.1.20:3306: ...
GREEN drain-bridge-internet-blocked [live]: 9.9.9.9:53: timeout after 5s, as a DROP produces; the spool forward drop counted N more packet(s) (A to B)
GREEN drain-bridge-subnet-blocked [live]: 10.20.1.20:3306: timeout after 5s, as a DROP produces; the spool forward drop counted N more packet(s) (A to B)
CLEANUP ok: removed container ..., container ..., network ...; no probe container, network or br-mailspool bridge is left
RESULT PASS
exit=0
```

The `INFO` line is a note: it says whether a default-bridge container reaches
`db1:3306`, and never changes the verdict. Exit codes: `0` pass; `1` a blocked
case is `RED` (paste the output: it is a finding, not something to patch); `2`
`REFUSED` or `INCONCLUSIVE`, nothing proven (paste the line); `3` `CLEANUP
FAILED`, which names the leftovers and prints the `docker rm -f -v` and
`docker network rm` commands that remove them (a leftover network on
`br-mailspool` would block the spool's own bridge later, so remove it before
anything else); `255` is `ssh` itself. Read back that nothing is left:

```bash
JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="$JUMP" root@10.20.1.100 "docker ps -a --filter name=zz-probe-mailspool- --format '{{.Names}}'; docker network ls --filter name=zz-probe-mailspool- --format '{{.Name}}'; ip link show dev br-mailspool 2>&1 | head -1"
```

Expect no container name, no network name, then `Device "br-mailspool" does not exist.`

**What this does not give you: a signal if it ever silently stops applying.**
Unlike `branchleft-nat.service`, whose reconciler refuses to run and fails the
unit when `DOCKER-USER` is absent, an app host that loses `DOCKER-USER` — a
switch to Docker's `nftables` firewall backend, which `20-install-docker.sh`
leaves free to happen under unattended-upgrades — keeps every tenant site
working while this policy's protection quietly stops existing. Closing that
gap needs a monitoring input this estate does not have yet (an alert on the
chain's absence or on the reconciler unit's state), and is filed as its own
piece of work rather than claimed here.

## Run the whole set

Set the host's own public address once, from a lookup — `<host>` is the
host's own name (`app1`, say), the same per-invocation identifier every
other section below substitutes by hand. The address itself is not: it is
assigned by Hetzner at server creation, the same way `edge1`'s own address
is looked up above rather than pasted as a literal. Every command below and
in "Confirm it took", "Granting a stack its own deploy slot", "Auditing and
revoking slots" and "Rotating the deploy key" reuses it; re-set it first if
you are returning to one of those sections independently, for a different
host, later:

```bash
HOST_IPV4=$(hcloud server ip <host>)
```

A host with no public address is provisioned through the gateway instead —
step 5 above carries the same two commands with the jump added:

```bash
scp -i ~/.ssh/id_ed25519_hetzner -r hetzner/provision/. root@"$HOST_IPV4":/root/platform-provision
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" 'find /root/platform-provision -type d -name __pycache__ -prune -exec rm -rf {} + && chmod +x /root/platform-provision/*.sh /root/platform-provision/*.py && /root/platform-provision/run-all.sh'
```

The key is the platform owner's — the one registered in the hcloud project and
injected on `root` at server creation. The CI deploy key cannot do this and is
not meant to: it reaches one command, and installing that command is the step
being performed here.

## Confirm it took

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" '
  systemctl is-active fail2ban unattended-upgrades docker &&
  test -x /usr/local/sbin/branchleft-deploy &&
  systemctl cat branchleft-compose@.service >/dev/null &&
  sshd -T | grep -E "^(passwordauthentication|permitrootlogin) "
'
```

Expect three `active` lines, no output from the two `test`/`cat` checks, and
`passwordauthentication no` with `permitrootlogin` reading either
`prohibit-password` or `without-password` -- OpenSSH treats them as the same
setting, and `sshd -T` on some distributions normalises to the deprecated
spelling. Any other value means the run did not complete, and the host
should be treated as unhardened until it does.

`00-harden-ssh.sh` already asserts the same values from `sshd -T` and exits
non-zero if any drop-in outranks its own, so a clean `run-all.sh` has proved
this too. It is repeated here because this block is also the answer to "is
that host still correct" months later, when nobody has run the scripts
recently.

## Granting a stack its own deploy slot

Every repository that deploys to an app host gets a keypair that reaches its
own stack and no other. No new tenant slot is granted: a tenant is placed on the
tenant ring by the ring controller on `ops1`, and no tenant repository gets a
slot. Slots remain for platform stacks, and for the branchLeft blog's repository
until the blog moves to the tenant ring. On a host running one stack the distinction is
invisible; on a host running ten tenants it is the whole boundary, because the
unscoped form of `branchleft-deploy` lets the caller name the stack. `hetzner/README.md`
carries the design; this is the procedure.

Run once per stack, before that repository's first deploy. Steps 1–3 are the
platform owner's; step 6 is the platform owner's too, because it writes a
credential into a repository.

```bash
# 1. Generate the keypair, on the workstation. One per stack, never reused --
#    a key installed against two slots resolves to whichever authorized_keys
#    entry sshd reaches first, which hands one repository a deploy into the
#    other's stack. The grant refuses it, but generating per slot is the habit
#    that means never meeting the refusal.
ssh-keygen -t ed25519 -N '' -C 'unused' -f ~/.ssh/id_ed25519_slot_<stack>

# 2. Refresh the provisioning scripts on the host, then drop any __pycache__
#    this workstation's own test runs left under provision/ before anything
#    else reads the directory. ($HOST_IPV4 is set under "Run the whole set"
#    above; re-set it here if returning to this section independently, for
#    whichever host is granting a slot.)
scp -i ~/.ssh/id_ed25519_hetzner -r hetzner/provision/. root@"$HOST_IPV4":/root/platform-provision
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  'find /root/platform-provision -type d -name __pycache__ -prune -exec rm -rf {} +'

# 3. Install the wrapper that understands --slot. Skip this on a host in
#    "Deploy tooling" above: the deploy_tooling role installs that wrapper
#    through the gated release, and this script must not run beside it. Run
#    it only on a host the role does not manage (micros1 today). NOT optional
#    there, on a host provisioned before slot keys existed: the grant would succeed, the key
#    would authenticate, and every deploy would fail with
#    `invalid stack name: '--slot'` because the forced command's argv means
#    nothing to the older wrapper. This is a provisioning script, so unlike
#    cloud-init it does reach an already-running host.
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  '/root/platform-provision/30-install-deploy-tooling.sh'

# 4. Install the public half. It travels on stdin, so the run leaves no copy
#    of it on the host to remember to delete.
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  '/root/platform-provision/provision_deploy_slot.py --public-key-file /dev/stdin <stack>' \
  < ~/.ssh/id_ed25519_slot_<stack>.pub
```

Expect a line per action, ending in `authorized_keys rendered with N slot
entries`. A refusal naming `--adopt-existing-stack` means this host already
runs a stack of that name: check it is not a platform stack before re-running
with the flag, because granting `website`'s slot to any repository hands
that repository the marketing site.

**Step 5 is the proof gate for the whole mechanism, not a formality.** Nothing
in CI can cover the path a slot key actually takes — sshd forced command →
`$SHELL -c` → `sudo -n` with no controlling terminal → stdin → wrapper — so
until this step runs on a real host, the mechanism is unproven. The specific
thing to watch: **sudo 1.9.14 and later enable `use_pty` by default**, which
changes how sudo relays stdin when it is not attached to a terminal. If that
interferes, 5b fails at the one channel the design depends on and the fix is a
`Defaults!/usr/local/sbin/branchleft-deploy !use_pty` drop-in, not a change to
the key.

The grant also moves `/home/deploy`, `/home/deploy/.ssh`, `authorized_keys` and
every file beneath the home to `root`, which is what stops the account
rewriting the restrictions it is subject to. That is a change under a file sshd
reads on every connection, so it is checked here rather than discovered by a
failed production deploy.

```bash
# 5a. The host-level key still authenticates and still reaches sudo.
ssh -i ~/.ssh/id_ed25519_deploy_<host> deploy@"$HOST_IPV4" \
  'sudo -n /usr/local/sbin/branchleft-deploy 2>&1 | head -2'

# 5b. The new slot key authenticates, and reaches its own stack only.
printf '%s\n' 'not-an-image' \
  | ssh -T -i ~/.ssh/id_ed25519_slot_<stack> deploy@"$HOST_IPV4"
```

Expect the wrapper's two usage lines from 5a, and from 5b
`branchleft-deploy: image reference must be digest-pinned`. That second
message is the proof that matters: the key authenticated, the forced command
ran, sudo passed stdin through, and the only thing left for the caller to
supply was the image. Silence or a hang at 5b is the `use_pty` case above.

**If 5a fails, diagnose before changing anything — and do not reach for
`chown -R deploy:deploy /home/deploy`.** That command restores exactly the
state the grant exists to remove: the account regains the ability to rewrite
`authorized_keys`, to delete the forced commands, and to create
`~/.ssh/authorized_keys2`, which sshd's default `AuthorizedKeysFile` still
includes. Every slot stays installed and every deploy keeps working, so
nothing else on the host would ever tell you the boundary is gone.
`root:deploy` at `0750`/`0640` satisfies `StrictModes`, so the ownership is
usually not the cause. Read the actual reason first:

```bash
# What sshd rejected, and what the paths actually look like.
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  'journalctl -u ssh -n 40 --no-pager | grep -iE "authorized|bad ownership|refus"; \
   ls -lan /home/deploy /home/deploy/.ssh; \
   sshd -T | grep -iE "authorizedkeysfile|strictmodes|pubkeyauth"'
```

If a rollback is genuinely the answer, **revoke every slot first** — otherwise
the host is left advertising scoped keys it is no longer enforcing:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  'for s in $(/root/platform-provision/provision_deploy_slot.py --list-slots | cut -d= -f1); do \
     /root/platform-provision/provision_deploy_slot.py --revoke "$s"; done; \
   chown -R deploy:deploy /home/deploy'
```

6. Put the private half in the deploying repository as an
   **environment-scoped** Actions secret on its `production` environment, so
   the required-reviewer rule stands in front of it:

```bash
gh secret set APP_HOST_DEPLOY_KEY --repo branchLeft/<repo> --env production \
  < ~/.ssh/id_ed25519_slot_<stack>
```

7. Delete the private half from the workstation. Its only copies should be the
   repository secret and the host's `authorized_keys`.

The deploying repository's step is then one command, with the reference on
stdin because the forced command discards its argv:

```bash
printf '%s\n' "ghcr.io/branchleft/<image>@sha256:<digest>" \
  | ssh -T -i "$KEY_FILE" -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile=known_hosts deploy@"$HOST_IPV4"
```

### Auditing and revoking slots

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  '/root/platform-provision/provision_deploy_slot.py --list-slots'
```

One `<stack>=SHA256:<fingerprint>` line per slot, comparable against
`ssh-keygen -lf ~/.ssh/id_ed25519_slot_<stack>.pub`. It is a verification
command, not just a listing — it refuses, naming what is wrong, if
`authorized_keys` carries a marked entry the register cannot explain, if two
slots share a key, or if anything under `/home/deploy` has drifted back to
being account-writable. Run it after any hand edit on a host, and after any
rollback.

Rotation is a re-run of step 4 with the new public half: `authorized_keys` is
rendered from the register rather than appended to, so the old key stops
working the moment the new one is written.

**Name that window rather than reading it as strictly better.** This is
revoke-then-prove, the reverse of the unscoped rotation below, which is
append-then-prove-then-remove. The trade is deliberate — rendering is what
makes it impossible to leave a replaced key behind as a second working entry,
which is the failure the unscoped procedure needs three ordered steps to avoid
— but it does mean that between step 4 and a successful step 5b, that stack has
no working deploy key. It is a small window on a stack that is not deploying at
that moment, and the recovery is re-running step 4 with the old public half.
Do not rotate a slot during an incident on that stack.

```bash
# Revoking. Immediate: the stack keeps running, and nothing can redeploy it.
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  '/root/platform-provision/provision_deploy_slot.py --revoke <stack>'
```

## Rotating the deploy key

Set `HOST_IPV4` fresh, for whichever host's key is being rotated, if you are
not continuing directly from a section above:

```bash
HOST_IPV4=$(hcloud server ip <host>)
```

This is the **unscoped, host-level** key — the one whose holder can name any
stack on the host. A slot key rotates by re-running the grant above instead,
because its `authorized_keys` entry is rendered rather than appended and the
append-then-remove ordering below would not apply.

The programme accepts a long-lived SSH deploy key in GitHub Actions secrets —
a weaker posture than a federated identity would give — on the
condition that rotation is a documented procedure rather than an intention.
This is that procedure.

**It cannot go through Pulumi.** `deployPublicKey` reaches the host through
cloud-init, and `userData` is in the component's `ignoreChanges` because
cloud-init has already run and the provider would otherwise propose rebuilding
the host. Changing the value in stack config is therefore a permanent silent
no-op: the preview is clean, the apply succeeds, and the host keeps the old
key. Update the config for accuracy if you like, but it is documentation, not
a mechanism.

Rotation is: write the new key, prove it works, then remove the old one. Never
collapse those into one step — a single-step swap that fails leaves no way in.

```bash
# 1. Generate the replacement, on the workstation.
ssh-keygen -t ed25519 -N '' -C 'deploy@<host>' -f ~/.ssh/id_ed25519_deploy_<host>_new

# 2. Append the public half, as root. The deploy account cannot edit its own
#    authorized_keys -- that is deliberate, and it is why this needs the
#    owner key.
ssh -i ~/.ssh/id_ed25519_hetzner root@"$HOST_IPV4" \
  "printf 'restrict %s\n' \"$(cat ~/.ssh/id_ed25519_deploy_<host>_new.pub)\" \
   >> /home/deploy/.ssh/authorized_keys"

# 3. Prove the new key works before anything is removed.
ssh -i ~/.ssh/id_ed25519_deploy_<host>_new deploy@"$HOST_IPV4" \
  'sudo -n /usr/local/sbin/branchleft-deploy 2>&1 | head -1'
```

Expect the wrapper's usage line. That proves the key authenticates _and_ that
sudo still grants the one command — a key that logs in but cannot deploy is
not a working rotation.

4. Replace the private half in the GitHub Actions secret for the repository
   that deploys this host, then run one real deploy through CI and watch it
   succeed.

5. Only then remove the old key's line from `/home/deploy/.ssh/authorized_keys`
   on the host, and delete the old private key from the workstation.

The `restrict` prefix in step 2 is not optional. Without it the new key has
agent and port forwarding that the old one did not, which is a quiet
privilege upgrade in the middle of a rotation.

## Then deploy a stack onto it

Per-role service provisioning — Caddy and CrowdSec on the edge, MySQL on the
database host, the Prometheus stack on the monitoring host — is not here. It
belongs with the stack that owns that role. What this runbook guarantees is
the base every one of them assumes: a hardened host with Docker, the Compose
unit template, and a deploy account that can pin an image and restart a stack.
