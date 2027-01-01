# Runbook — adopting the tenants project's hand-made servers

`edge-t`, `db-t1` and `app-t1` were made by hand in the Hetzner Console, in the
`tenants` project, as CX23, in `nbg1`, on Debian 13, with the SSH key registered
under the name in `ownerSshKeyNames`. This runbook brings them under the tenants stack
(`hetzner/tenants.ts`) without creating, replacing or rebuilding any of them.
Everything here is the platform owner's: it reads and changes production, and
nothing in it is run by an agent. `micros1` is a fourth hand-made server, made later, with its
own section at the end.

CI plans and applies the tenants stack on a merge to `main` that changes its inputs
(`hetzner-tenants-plan` and `hetzner-tenants-apply` in `.github/workflows/ci.yml`):
the apply waits in the `production` environment for the owner's approval, and a plan
with no change skips it. Merging the change that carries this runbook changes no
server. The adoption applies below are still the owner's hand applies, which
`CLAUDE.md` allows for first-time provisioning and gated migrations, because each
stage is checked between applies. Once an adoption change is merged, the plan CI
shows for it is the same plan; approve its apply there instead of running
`pulumi up` again, or reject it if the hand apply already ran. The Hetzner token
and passphrase CI reads are the repository secrets `HCLOUD_TOKEN_TENANTS` and
`PULUMI_PASSPHRASE_HETZNER_TENANTS`; CI reads the salt from the stack's state.

The `app-t1` section at the end is the exception to the hand applies: its two stack
applies (its steps 4 and 8) run in CI. An agent opens each stack change as a signed pull
request, the owner merges it, and the owner approves the `production` apply that the merge
starts. There is no `pulumi config set` and no `pulumi up` in that section. Every command
that touches the server, its network or its address stays the owner's hand step, because
no CI job holds a credential for it.

## What the servers look like when this starts

- One console firewall, `hold-no-inbound`, is attached to all three. It has no
  inbound rule (SSH and ICMP included are dropped) and no outbound rule (all
  outbound is allowed). It is the only thing between each public server and the internet,
  so **it is never detached from a public server before the stack's own firewall is attached to that same server**. A public server with no firewall attached is open to the internet. A private-only server has no public interface for a firewall to filter: `hold-no-inbound` stays attached to it and is never detached.
- `edge-t` has a public IPv4 and IPv6 address.
- `db-t1` and `app-t1` have no IPv4 address. Each is in one of two states, and
  this runbook has a path for each:
  - **Case A.** Attached to the tenants network, with no public address at all.
    `db-t1` is at `10.20.1.200`.
  - **Case B.** Not attached to the network, with a public IPv6 address only.
- Cloud-init has run, but only the image's own: none of this repository's user-data
  ran. The `deploy` account, the SSH hardening and the packages it would have
  installed are not there. Step 4 does by hand what that document does.

## How the stack adopts them

`Host` takes an optional `adopt` argument (`hetzner-host/README.md`, "Adopting a
server made by hand"), set per host in the stack config as `edgetAdopt` and
`dbt1Adopt`. It imports the server and, for a public host, its two primary IPs, by
id. `userData`, `sshKeys`, `image` and `firewallIds` are ignored, so none of the
fields the provider treats as replacing can plan a replacement. `publicNets` is
ignored too, at both stages and on both hosts: the provider never reads a server's
public interface into state, so declaring it would make the first apply power the
server off and delete the primary IP it unassigns. The addresses are held by the
imported primary IP resources.

Adoption has two stages, set with `adopt.stage`:

| Stage                  | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                    | Why                                                                                                                                       |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `import` (the default) | Imports by id and leaves protection, labels and the primary IPs' names and settings alone. Attaches the stack's firewall on a public host.                                                                                                                                                                                                                                                                                                      | Pulumi refuses an import whose inputs differ from the live resource, and a console-made server differs from the program in exactly those. |
| `converge`             | The same program with them declared: an in-place update that turns on delete and rebuild protection, sets the labels, renames the addresses `edge-t-ipv4` and `edge-t-ipv6` and turns off their auto-delete. On a private-only host it checks the network and attaches no firewall: a private-only host has no public interface for one to filter. The absence of a public address is the owner's check in step 9: the stack does not check it. | The host ends exactly as the program declares it.                                                                                         |

Leave `stage: converge` set for the life of the host. Do not remove the adopt
config afterwards: on a public host the firewall attachment is part of it, and removing it would
detach the stack's firewall.

**No unfiltered window.** This applies to hosts with a public interface only. The stack's firewall is attached with a
`FirewallAttachment`, which adds to the firewalls already on the server. The
owner's `hold-no-inbound` stays attached until the stack's firewall is attached and
checked, and is detached by hand after. At no point does a server have no
firewall. The stack never declares `firewallIds` on an adopted server, so it never
plans to rewrite the live set.

**Why `db-t1` and `app-t1` get no firewall attachment.** A Hetzner Cloud Firewall
filters only a server's public interface, and a private-only host has none, so the
provider refuses the attachment ("no public network interfaces found"). The stack
still declares their own firewalls, and `hold-no-inbound` stays on them as an inert
second line. While a leftover public IPv6 address is on the server (case B),
`hold-no-inbound` is what filters it; step 9 removes that address.

**Why the stack does not remove a leftover public address itself.** Unassigning a
primary IP needs the server powered off, and the component's own notes record that
flipping a live host from public to private wedges the stack mid-update. It is a
console step here, done once, with the server off.

## 0. Before anything

The merge of the change that carries this runbook is done, and this checkout is
that commit:

```bash
git -C ~/branchLeft/shared-infra log -1 --oneline
```

Select the hcloud context for the `tenants` project (the same three pastes as
`../RUNBOOK-estate-project-move.md`, step 4):

```bash
hcloud context list
```

```bash
read -r HCLOUD_CONTEXT
```

```bash
hcloud context use "${HCLOUD_CONTEXT}"
```

Check the project is the tenants one. It holds the three servers and the marker
firewall, and nothing else:

```bash
hcloud server list
```

```bash
hcloud firewall list
```

Expect `edge-t`, `db-t1` and `app-t1`, and the firewalls `hold-no-inbound` and
`project-marker-tenants`. If `edge1`, `db1`, `mx1` or any other name appears, the
context is the wrong project: stop.

## 1. Read the ids

The ids are not repeated in this runbook. Read each from the Console and paste it (`app-t1`'s is also in the stack file: see its section). In the
Console (the `tenants` project), open **Servers**, then each server: the numeric id
is the number after `/servers/` in the page address and under **Overview**. Primary
IPs are under **Networking**, **Primary IPs**; open `edge-t`'s IPv4 and IPv6 and
read the id from the address the same way.

```bash
read -r EDGET_SERVER_ID
```

```bash
read -r EDGET_IPV4_ID
```

```bash
read -r EDGET_IPV6_ID
```

```bash
read -r DBT1_SERVER_ID
```

Check that each id names the thing you think it does. Each line must print the
name shown:

```bash
hcloud server describe "${EDGET_SERVER_ID}" -o format='{{.Name}}{{"\n"}}'
```

Expect `edge-t`.

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{.Name}}{{"\n"}}'
```

Expect `db-t1`.

```bash
hcloud primary-ip describe "${EDGET_IPV4_ID}" -o format='{{.Type}} {{.AssigneeID}}{{"\n"}}'
```

Expect `ipv4` and `edge-t`'s server id.

```bash
hcloud primary-ip describe "${EDGET_IPV6_ID}" -o format='{{.Type}} {{.AssigneeID}}{{"\n"}}'
```

Expect `ipv6` and `edge-t`'s server id.

## 2. Checks that stop the runbook

Each of these is read-only. Any answer other than the expected one is a stop, not a
workaround.

The type and location of each server (`cx23`, `nbg1`):

```bash
hcloud server describe "${EDGET_SERVER_ID}" -o format='{{.ServerType.Name}} {{.Datacenter.Location.Name}}{{"\n"}}'
```

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{.ServerType.Name}} {{.Datacenter.Location.Name}}{{"\n"}}'
```

`edge-t` must **not** already be on a network. The stack attaches it (an in-place
action on the running server), and a hand attachment makes the stack's attachment
fail:

```bash
hcloud server describe "${EDGET_SERVER_ID}" -o format='{{len .PrivateNet}}{{"\n"}}'
```

Expect `0`. If it is `1`, detach it in the Console (**Networking**, the network's
menu, **Detach**) and ask again.

The tenants network. Either it does not exist, or the stack made it. A network
named `tenants` that the stack's state does not hold would make the stack's create
fail on the name, and adopting it is not covered here:

```bash
hcloud network list
```

```bash
cd ~/branchLeft/shared-infra/hetzner/tenants
```

```bash
pulumi stack --show-urns
```

If `hcloud network list` shows `tenants` and `pulumi stack --show-urns` shows no
`hcloud:index/network:Network::tenants`, stop and hand the two outputs back.

For `db-t1` and `app-t1`, which case is each? The first number is how many networks
it is attached to (case A is `1`, case B is `0`); the second is its IPv4 address
(`<nil>` or empty in both cases: if it has one, stop):

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{len .PrivateNet}} {{.PublicNet.IPv4.IP}}{{"\n"}}'
```

For case A, the address on the network must be the register address, `10.20.1.200`:

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{range .PrivateNet}}{{.IP}}{{"\n"}}{{end}}'
```

And the firewall on each of the three must be `hold-no-inbound` alone:

```bash
hcloud firewall describe hold-no-inbound -o format='{{range .AppliedTo}}{{.Server.ID}}{{"\n"}}{{end}}'
```

## 3. Open SSH on edge-t for the owner, and only on edge-t

`hold-no-inbound` is shared by all three servers and stays untouched. A separate
temporary firewall carries one rule, on `edge-t` alone, and is deleted in step 11.

The address SSH is accepted from is read, not typed into a file. It is the public
IPv4 address the workstation reaches Hetzner from:

```bash
read -r OWNER_IPV4
```

```bash
case "${OWNER_IPV4}" in ''|*[^0-9.]*) echo "not an IPv4 address: ${OWNER_IPV4}"; false;; esac
```

```bash
hcloud firewall create --name bootstrap-ssh-edge-t
```

```bash
hcloud firewall add-rule bootstrap-ssh-edge-t --direction in --protocol tcp --port 22 --source-ips "${OWNER_IPV4}/32" --description 'owner bootstrap SSH, temporary'
```

```bash
hcloud firewall apply-to-resource bootstrap-ssh-edge-t --type server --server edge-t
```

```bash
EDGET_IPV4=$(hcloud server describe "${EDGET_SERVER_ID}" -o format='{{.PublicNet.IPv4.IP}}')
```

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"${EDGET_IPV4}" 'hostname; id -un'
```

Expect `edge-t` and `root`. The key is `~/.ssh/id_ed25519_hetzner`, the one the other
runbooks here use for the key registered under the name in `ownerSshKeyNames`. If SSH is
refused, the Console's server page lists the firewalls it carries: the temporary
one must be there.

## 4. Do by hand what first-boot user-data would have done

The user-data is `renderCloudInit` in `hetzner-host/cloudInit.ts`: it creates the
`deploy` account with the host's CI key (restricted, no shell grants, one sudo
command), writes the SSH hardening drop-in, installs three packages and creates two
directories. This block does the same on a host it did not run on. Run it on
`edge-t` now and on `db-t1` in step 9; it is safe to run twice.

Generate the deploy key for `edge-t`, on the workstation. The private half goes to
the repository's deploy secret as `RUNBOOK-provision-host.md`, "Rotating the deploy
key", describes; the public half goes into the stack config in step 5:

```bash
ssh-keygen -t ed25519 -N '' -C 'deploy@edge-t' -f ~/.ssh/id_ed25519_deploy_edge-t
```

Run the bootstrap on `edge-t`:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"${EDGET_IPV4}" "DEPLOY_PUBLIC_KEY='$(cat ~/.ssh/id_ed25519_deploy_edge-t.pub)' HOST_NAME=edge-t sh -s" <<'BOOTSTRAP'
set -eu
[ "$(hostname)" = "$HOST_NAME" ]
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl gnupg
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --comment 'CI deploy account' deploy
passwd -l deploy
install -d -m 0700 -o deploy -g deploy /home/deploy/.ssh
printf 'restrict %s\n' "$DEPLOY_PUBLIC_KEY" > /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 0600 /home/deploy/.ssh/authorized_keys
printf 'deploy ALL=(root) NOPASSWD: /usr/local/sbin/branchleft-deploy\n' > /etc/sudoers.d/50-branchleft-deploy
chmod 0440 /etc/sudoers.d/50-branchleft-deploy
visudo -cf /etc/sudoers.d/50-branchleft-deploy
install -d -m 0755 -o root -g root /etc/branchleft /opt/branchleft
cat > /etc/ssh/sshd_config.d/01-branchleft-hardening.conf <<'HARDENING'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
HARDENING
chmod 0644 /etc/ssh/sshd_config.d/01-branchleft-hardening.conf
/usr/sbin/sshd -t
systemctl reload ssh
echo bootstrap ok
BOOTSTRAP
```

Expect `bootstrap ok`. The hostname line fails the block, with nothing changed, if
the server's hostname is not `edge-t`. Then confirm the hardening is the one in
force, and that the owner key still gets in:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner root@"${EDGET_IPV4}" 'sshd -T | grep -E "^(passwordauthentication|permitrootlogin) "'
```

Expect `passwordauthentication no` and `permitrootlogin prohibit-password`.

The `deploy` account's one sudo command, `/usr/local/sbin/branchleft-deploy`, is
installed by the provisioning run (`../RUNBOOK-provision-host.md`), not by this
block, exactly as it is for a host that cloud-init created.

## 5. Set up the stack and adopt edge-t (first apply)

The stack needs its token, its passphrase and its backend credentials, set the way
`../RUNBOOK-estate-project-move.md` step 6 sets the estate stack's: the token with
`pulumi config set --secret hcloud:token` (it prompts; pass no value), in the
working copy only, and never committed.

```bash
cd ~/branchLeft/shared-infra/hetzner/tenants
```

Record the deploy key and the adoption of `edge-t`:

```bash
pulumi config set edgetDeployPublicKey "$(cat ~/.ssh/id_ed25519_deploy_edge-t.pub)"
```

```bash
pulumi config set --path edgetAdopt.serverId "${EDGET_SERVER_ID}"
```

```bash
pulumi config set --path edgetAdopt.ipv4Id "${EDGET_IPV4_ID}"
```

```bash
pulumi config set --path edgetAdopt.ipv6Id "${EDGET_IPV6_ID}"
```

The stage is `import` by default; set it so the file says so:

```bash
pulumi config set --path edgetAdopt.stage import
```

Preview, and keep the plan for the delete guard:

```bash
pulumi preview --diff
```

What the preview must show for the first apply:

- `import` of `hcloud:index/server:Server edge-t` and of the two primary IPs
  `edge-t-ipv4` and `edge-t-ipv6`.
- `create` of: the tenants network, its subnet, the `edge-t` firewall, the
  `edge-t-firewall-attachment`, the `edge-t-network` attachment, and the default
  route. Nothing for `db-t1` (`dbt1Enabled` is absent).
- No `replace`, no `delete`, no `update` of `edge-t`'s server naming `userData`,
  `sshKeys`, `image` or `firewallIds`, and no warning that inputs to an import do
  not match the existing resource.

Any `replace` or `delete`, any `create` of an `hcloud:index/server:Server` or of a
primary IP, or an import warning is a stop. A `create` of a server means the adopt
config did not take: do not apply, and do not "fix" it by removing the config.

Run the delete guard against the same plan:

```bash
pulumi preview --json > ~/tenants-adopt-plan.json
```

```bash
python3 ~/branchLeft/shared-infra/scripts/assert-no-hetzner-deletes.py ~/tenants-adopt-plan.json
```

Expect exit status 0. Then apply:

```bash
pulumi up
```

## 6. Detach hold-no-inbound from edge-t, after checking the stack's firewall is on

Two firewalls must be attached to `edge-t`: `hold-no-inbound` and `edge-t`. The
applied-to list of the stack's firewall must name `edge-t`'s id:

```bash
hcloud firewall describe edge-t -o format='{{range .AppliedTo}}{{.Server.ID}}{{"\n"}}{{end}}'
```

Expect `${EDGET_SERVER_ID}`. Its rules must be SSH from edge1's public address as a
/32, 80, 443 and ICMP, and nothing else:

```bash
hcloud firewall describe edge-t
```

Only then:

```bash
hcloud firewall remove-from-resource hold-no-inbound --type server --server edge-t
```

If the first check printed nothing, **do not run the detach**. `edge-t` is held by
`hold-no-inbound` and the temporary firewall alone: stop and hand back the output of
`pulumi preview`.

## 7. Provision edge-t and prove the gateway before db-t1

`edge-t` is the tenants network's gateway. Everything below is in
`../RUNBOOK-provision-host.md`; the part that must be true before step 9 is its
"A second network, a second gateway": the `egress_nat` role converged on `edget`
and the forwarding proven with Docker running. The stack's firewall accepts SSH on
`edge-t` from `edge1`'s address only, so that runbook's commands run from `edge1`;
the temporary firewall from step 3 stays until step 11, so the workstation can
still reach `edge-t` directly for step 9.

"Forwarding proven" is scripted: `RUNBOOK-edget-gateway-proof.md`, its sections 2 and
3, run from the workstation through `edge1`, prove that a source inside
`10.20.1.0/24` reaches the internet only through the masquerade and that a source
outside it gets no reply, red then green. Run them here, before step 9.

## 8. Converge edge-t and adopt db-t1 (second apply)

Generate `db-t1`'s deploy key first, on the workstation. Its public half is read by
the next commands and by step 9:

```bash
ssh-keygen -t ed25519 -N '' -C 'deploy@db-t1' -f ~/.ssh/id_ed25519_deploy_db-t1
```

```bash
cd ~/branchLeft/shared-infra/hetzner/tenants
```

```bash
pulumi config set --path edgetAdopt.stage converge
```

```bash
pulumi config set dbt1Enabled true
```

```bash
pulumi config set dbt1DeployPublicKey "$(cat ~/.ssh/id_ed25519_deploy_db-t1.pub)"
```

```bash
pulumi config set --path dbt1Adopt.serverId "${DBT1_SERVER_ID}"
```

```bash
pulumi config set --path dbt1Adopt.stage import
```

```bash
pulumi preview --diff
```

Expect:

- `edge-t`: updates in place only, to protection, labels, the primary IPs' names
  (`edge-t-ipv4`, `edge-t-ipv6`), their auto-delete (off) and their delete
  protection (on). The addresses themselves do not change. No replace.
- `db-t1`: `import` of the server, `create` of the `branchleft:hetzner:Host` component (a Pulumi
  grouping, no Hetzner API call) and `create` of the `db-t1` firewall (declared and never
  attached: a private-only host gets no attachment). No primary IP, no attachment, no update to the network or the public
  interface.

The same stops as step 5 apply. Then the delete guard and the apply, as there:

```bash
pulumi preview --json > ~/tenants-adopt-plan.json
```

```bash
python3 ~/branchLeft/shared-infra/scripts/assert-no-hetzner-deletes.py ~/tenants-adopt-plan.json
```

```bash
pulumi up
```

## 9. Make db-t1 private-only, and bootstrap it

`db-t1` is reached from the workstation through `edge-t`, over the private network,
which no Hetzner firewall filters.

### Case B only: attach the network, bootstrap, then remove the public address

Skip to "Case A and B" if step 2 showed the server on the network at `10.20.1.200`.

Attach the network at the register address. This works on a running server:

```bash
hcloud server attach-to-network "${DBT1_SERVER_ID}" --network tenants --ip 10.20.1.200
```

Bootstrap `db-t1` through `edge-t` (the block below), and prove it, **before**
removing the public address: it is the way in until the private path works.

### Case A and B: bootstrap db-t1

A private-only host's DHCP lease carries the subnet route and never a default, so the
bootstrap sets the default route and the resolvers first. They are the same two
commands `renderCloudInit` runs on every boot of a private-only host, and the
provisioning run installs the permanent unit that replaces them.

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@${EDGET_IPV4}" root@10.20.1.200 'hostname; ip -4 route show'
```

Expect `db-t1`, and a route for `10.20.1.0/24` via a gateway. Then the bootstrap
itself:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@${EDGET_IPV4}" root@10.20.1.200 "DEPLOY_PUBLIC_KEY='$(cat ~/.ssh/id_ed25519_deploy_db-t1.pub)' HOST_NAME=db-t1 sh -s" <<'BOOTSTRAP'
set -eu
[ "$(hostname)" = "$HOST_NAME" ]
GW=$(ip -4 route show | awk '$1 != "default" && $1 != "169.254.169.254" { for (i=1;i<=NF;i++) if ($i=="via") { print $(i+1); exit } }')
[ -n "$GW" ] && ip route replace default via "$GW"
mkdir -p /etc/resolvconf/resolv.conf.d
{ echo 'nameserver 185.12.64.1'; echo 'nameserver 185.12.64.2'; } > /etc/resolvconf/resolv.conf.d/head
resolvconf -u || true
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y ca-certificates curl gnupg
id deploy >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --comment 'CI deploy account' deploy
passwd -l deploy
install -d -m 0700 -o deploy -g deploy /home/deploy/.ssh
printf 'restrict %s\n' "$DEPLOY_PUBLIC_KEY" > /home/deploy/.ssh/authorized_keys
chown deploy:deploy /home/deploy/.ssh/authorized_keys
chmod 0600 /home/deploy/.ssh/authorized_keys
printf 'deploy ALL=(root) NOPASSWD: /usr/local/sbin/branchleft-deploy\n' > /etc/sudoers.d/50-branchleft-deploy
chmod 0440 /etc/sudoers.d/50-branchleft-deploy
visudo -cf /etc/sudoers.d/50-branchleft-deploy
install -d -m 0755 -o root -g root /etc/branchleft /opt/branchleft
cat > /etc/ssh/sshd_config.d/01-branchleft-hardening.conf <<'HARDENING'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
HARDENING
chmod 0644 /etc/ssh/sshd_config.d/01-branchleft-hardening.conf
/usr/sbin/sshd -t
systemctl reload ssh
echo bootstrap ok
BOOTSTRAP
```

Expect `bootstrap ok`. The `apt-get` lines are the proof that the NAT path from step 7
works; if they fail on name resolution or a timeout, the gateway is not proven: go
back to step 7, do not continue.

Then provision `db-t1` as `../RUNBOOK-provision-host.md`, "5. Provision a host that
has no public address", describes. That installs the permanent default-route unit.

### Case B only: remove the public IPv6 address

Only after the private path above works. The leftover address is filtered by
`hold-no-inbound`, which has no inbound rule, and the stack's firewall is never
attached to a private-only host. Read the primary IP id from the Console (**Primary IPs**, the
IPv6 assigned to `db-t1`):

```bash
read -r DBT1_LEFTOVER_IPV6_ID
```

```bash
hcloud primary-ip describe "${DBT1_LEFTOVER_IPV6_ID}" -o format='{{.Type}} {{.AssigneeID}}{{"\n"}}'
```

Expect `ipv6` and `${DBT1_SERVER_ID}`. If it says anything else, stop. Then, with the
server powered off:

```bash
hcloud server shutdown "${DBT1_SERVER_ID}"
```

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{.Status}}{{"\n"}}'
```

Expect `off` (ask again until it is). If it will not stop, use
`hcloud server poweroff "${DBT1_SERVER_ID}"`: `db-t1` holds no data yet.

```bash
hcloud primary-ip unassign "${DBT1_LEFTOVER_IPV6_ID}"
```

```bash
hcloud primary-ip delete "${DBT1_LEFTOVER_IPV6_ID}"
```

```bash
hcloud server poweron "${DBT1_SERVER_ID}"
```

### Case A and B: confirm it is private-only

Both IDs must be `0`: there is no public address of either family on the server.

```bash
hcloud server describe "${DBT1_SERVER_ID}" -o format='{{.PublicNet.IPv4.ID}} {{.PublicNet.IPv6.ID}}{{"\n"}}'
```

And the private path still answers, over the way the stack and Ansible use:

```bash
ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@${EDGET_IPV4}" root@10.20.1.200 'hostname; ip -4 route show default'
```

## 10. Converge db-t1 (third apply)

```bash
cd ~/branchLeft/shared-infra/hetzner/tenants
```

```bash
pulumi config set --path dbt1Adopt.stage converge
```

```bash
pulumi preview --diff
```

Expect for `db-t1` only: updates in place to protection and labels, and no firewall
attachment, since a private-only host gets none. Nothing for the network or the public interface: if the
preview proposes a change to either, the server is not in the state step 9 left it,
and the apply stops there. No replace, no delete, nothing on `edge-t`.

```bash
pulumi preview --json > ~/tenants-adopt-plan.json
```

```bash
python3 ~/branchLeft/shared-infra/scripts/assert-no-hetzner-deletes.py ~/tenants-adopt-plan.json
```

```bash
pulumi up
```

Do not detach `hold-no-inbound` from `db-t1`. It stays on as an inert second line:
with no public interface it filters nothing, and it would filter again if one were
ever added. There is no firewall attachment on `db-t1` to check.

## 11. Remove the temporary SSH firewall and prove nothing is left to change

Detach and delete the firewall from step 3:

```bash
hcloud firewall remove-from-resource bootstrap-ssh-edge-t --type server --server edge-t
```

```bash
hcloud firewall delete bootstrap-ssh-edge-t
```

Do not delete `hold-no-inbound` here. It stays on `db-t1` and `app-t1` as an inert
second line (step 10), so this step does not apply to it. Whether to delete it later
is the owner's decision.

Run the SSH probe of `RUNBOOK-edget-gateway-proof.md` (its section 4) now: from the
workstation it must show SSH to `edge-t` refused, and from `edge1` accepted. Run it once
before the first command of this step as well, when it must show SSH accepted from the
workstation: the red case.

The stack and the live project now agree. This must report no changes, for either
host and for the addresses:

```bash
cd ~/branchLeft/shared-infra/hetzner/tenants
```

```bash
pulumi preview --diff
```

```bash
pulumi refresh --preview-only
```

Record the config in git. The ids, the stage and the two public deploy keys are not
secret. The stack file gets `edgetAdopt`, `dbt1Adopt` (both with `stage:
converge`), `dbt1Enabled: "true"`, `edgetDeployPublicKey` and `dbt1DeployPublicKey`;
the token and the passphrase salt never do (`CLAUDE.md`). Reverting a working-copy
`hcloud:token` is not needed when the token is supplied through the `HCLOUD_TOKEN` environment variable, as nothing is then written to the working copy. Only if the token was set in the working copy with `pulumi config set`, revert it as step 6 of `../RUNBOOK-estate-project-move.md` describes, and open that as its own change.

## app-t1

**Status (updated 20 Dec 2026): steps 7 and 8 are done.** Step 7 (remove the leftover public IPv6 address, confirm private-only) was done by the owner on 26 Nov 2026 at 16:36 UTC, answer "0 0", recorded on workspace#3612. Step 8 (move `appt1Adopt` to `stage: converge`) landed as shared-infra PR 1136 (commit 079d8484, 26 Nov 2026 16:53 UTC), and the owner applied it at 21:00 UTC the same day (run 45894666276): the server was updated in place, 16 unchanged, nothing replaced or deleted. The steps below are the record of how it was done; read them as history, not as work still to do.

`app-t1` is declared in `hetzner/tenants.ts` behind `appt1Enabled`, which the stack file does
not set, so a merge of that change plans and creates nothing. Its register address is
`10.20.1.201` (`TENANTS_HOST_IPS.appT1`), its type is CX23 and its location is `nbg1`, as for the
other two. It is adopted the same way as `db-t1`, with the same `adopt` argument on the same
`Host`.

### Its console state is case B

The owner read it in the Console on 13 Nov 2026 at 21:58Z: no IPv4 address, one public IPv6 address
and nothing else public, and attached to no network. That is **case B**. Its Hetzner server id is
recorded where `db-t1`'s is, in `Pulumi.production.yaml` as `appt1Adopt.serverId`, at
`stage: import`. It is inert while `appt1Enabled` is absent. Where the steps below read
`APPT1_SERVER_ID`, paste that value.

What is code and what is the owner's:

- **Code, in the change that carries this section.** The register address, the `Host` declaration
  with its network at `10.20.1.201` declared on the server (`hetzner-host/host.ts` attaches a
  private-only host's network inline), the `app-t1` firewall, the adopt id and the `appt1` playbook,
  trust file and enrolment rows. At `stage: converge` the stack compares the live network
  attachment with that declaration, so a hand attachment at any other address plans an update.
- **An agent's.** The two pull requests that change `Pulumi.production.yaml` (steps 4 and 8). An
  agent never connects to the server, never reads the Console and never approves an apply.
- **The owner's.** Every command below, the merge of each stack change and the approval of each
  apply. The import stage ignores `networks` on a private-only host (`hetzner-host/README.md`,
  "Two stages"), and the bootstrap needs the private path, so the first attachment is a hand step,
  as in main runbook step 9.

### The steps, in this order

This section's steps are numbered 1 to 9. Every other step number below is written "main runbook
step N" and means a numbered section of this file above this one (`## 0.` to `## 11.`).

Run main runbook step 0 first, for the `tenants` context. The stops are those of main runbook
steps 2 and 5: any answer other than the one expected is a stop. The shell variables below live in
the terminal that set them: in a new terminal, run step 1's reads again.

1. **Read the ids, and check the case.** Paste each id as main runbook step 1 describes: `app-t1`'s
   (also in the stack file), and `edge-t`'s, which step 5 reaches `app-t1` through:

   ```bash
   read -r APPT1_SERVER_ID
   ```

   ```bash
   read -r EDGET_SERVER_ID
   ```

   `edge-t`'s public address, as main runbook step 3 reads it:

   ```bash
   EDGET_IPV4=$(hcloud server describe "${EDGET_SERVER_ID}" -o format='{{.PublicNet.IPv4.IP}}')
   ```

   The public IPv4 address SSH to `edge-t` is accepted from, as in main runbook step 3. Step 5 needs
   it only if `bootstrap-ssh-edge-t` has been removed, and reading it now means no variable is unset
   there:

   ```bash
   read -r OWNER_IPV4
   ```

   ```bash
   case "${OWNER_IPV4}" in ''|*[^0-9.]*) echo "not an IPv4 address: ${OWNER_IPV4}"; false;; esac
   ```

   ```bash
   hcloud server describe "${APPT1_SERVER_ID}" -o format='{{.Name}} {{.ServerType.Name}} {{.Datacenter.Location.Name}} {{len .PrivateNet}}{{"\n"}}'
   ```

   Good is `app-t1 cx23 nbg1 0`. A `1` means case A: skip step 2. Then the firewalls on the server
   must be `hold-no-inbound` alone. The first command lists the ids of the firewalls the server
   carries, the second is `hold-no-inbound`'s id, and good is the same single id from both:

   ```bash
   hcloud server describe "${APPT1_SERVER_ID}" -o format='{{range .PublicNet.Firewalls}}{{.Firewall.ID}}{{"\n"}}{{end}}'
   ```

   ```bash
   hcloud firewall describe hold-no-inbound -o format='{{.ID}}{{"\n"}}'
   ```

2. **Attach it to the network at the register address.** Works on a running server:

   ```bash
   hcloud server attach-to-network "${APPT1_SERVER_ID}" --network tenants --ip 10.20.1.201
   ```

   ```bash
   hcloud server describe "${APPT1_SERVER_ID}" -o format='{{range .PrivateNet}}{{.IP}}{{"\n"}}{{end}}'
   ```

   Good is exactly `10.20.1.201`. Any other address is a stop: detach it in the Console and ask again.
   Undo: `hcloud server detach-from-network "${APPT1_SERVER_ID}" --network tenants`. Nothing else
   is changed on the server, and the stack does not know about the attachment until step 8.

3. **Generate the deploy key**, on the workstation. The private half stays there and is never
   pasted anywhere; the public half goes into the stack file in step 4:

   ```bash
   ssh-keygen -t ed25519 -N '' -C 'deploy@app-t1' -f ~/.ssh/id_ed25519_deploy_app-t1
   ```

   Good is a `Your public key has been saved` line. If the file already exists, `ssh-keygen` asks
   before it overwrites: answer `n`, and the existing key is the one to use. The key has no
   passphrase, as for the other two hosts. Then print the public half and give that one line to the
   agent session that opens step 4's pull request. It is a public key, not a secret:

   ```bash
   cat ~/.ssh/id_ed25519_deploy_app-t1.pub
   ```

   Good is one line, `ssh-ed25519` then the key then `deploy@app-t1`. The credential register has
   no entry for this key, and none is needed: only the public half leaves the workstation.

4. **First apply, at `stage: import`, through CI.** There is no command to run. The first deploy of
   a stack is the owner's, so three things are yours, in this order:

   - **Merge the stack change.** An agent opens a signed pull request that adds two lines to
     `hetzner/tenants/Pulumi.production.yaml` and nothing else: `branchleft-hetzner-tenants:appt1Enabled`
     set to `"true"`, and `branchleft-hetzner-tenants:appt1DeployPublicKey` set to the public line
     from step 3. `appt1Adopt` is already there at `stage: import`. The file is yours in
     `CODEOWNERS` (`Pulumi*.yaml`), so you merge it. The merge starts a run of the `CI` workflow
     (`ci.yml`) in `branchLeft/shared-infra`.
   - **Read the plan.** Open that run from the merge commit's checks. The job `Plan (hetzner tenants,
pulumi preview)` has finished and its summary, titled `Hetzner tenants plan — read before
approving the apply`, holds the plan as JSON. Read the `op` and `urn` of each entry in `steps`.
     Good is: one `import` whose `urn` ends `hcloud:index/server:Server::app-t1`, one `create` of the
     `branchleft:hetzner:Host` component (a Pulumi grouping, no Hetzner API call), one `create` whose
     `urn` ends `hcloud:index/firewall:Firewall::app-t1-firewall` (declared, never attached), and
     every other entry, if the summary lists any, `same`. A `create` of a server, any `replace` or `delete`, any primary IP, any attachment,
     or an import warning is a stop. The plan job also runs the delete guard
     (`scripts/assert-no-hetzner-deletes.py`) and fails on a delete, so a red plan job is a stop and
     nothing is waiting for you.
   - **Approve the apply.** On the run's page press **Review deployments**, tick `production`,
     write nothing, and press **Approve and deploy**. To refuse, press **Reject** in the same
     dialog and hand back the summary. The job `Apply (hetzner tenants, pulumi up)` then re-reads
     the plan, runs the delete guard again and applies. Good is that job green.

   The apply puts `app-t1` into the stack's state and creates the `branchleft:hetzner:Host` component and
   one firewall; it changes nothing on the server. Undo: "Rolling an adopted host back out of the stack" below.

5. **Bootstrap it through `edge-t`.** Main runbook step 9's "Case A and B: bootstrap db-t1" block (its
   two `ssh` commands), with three substitutions and no others: the address `10.20.1.201` for
   `10.20.1.200`, `HOST_NAME=app-t1` for `HOST_NAME=db-t1`, and `~/.ssh/id_ed25519_deploy_app-t1.pub`
   for the `db-t1` key. It uses `EDGET_IPV4`, set in step 1 of this section. If main runbook step 11
   has already removed `bootstrap-ssh-edge-t` (`hcloud firewall list`), the workstation cannot reach
   `edge-t`: first run main runbook step 3's `hcloud firewall create`, `add-rule` and
   `apply-to-resource` commands, which use `OWNER_IPV4`, set in step 1 of this section, and after step 7
   of this section run main runbook step 11's two commands that detach and delete it again. Good is
   `bootstrap ok`, with the `apt-get` lines having succeeded through the gateway.

6. **Enrol it for the gated Ansible run.** Run the `appt1` host section of
   [`ansible-enrol-host-for-ci-runbook.md`](https://github.com/branchLeft/ghost-platform-docs/blob/main/ansible-enrol-host-for-ci-runbook.md)
   in `ghost-platform-docs`, from its Part 0 to its Part 5. It replaces this step's earlier text, which
   sent you to `RUNBOOK-provision-host.md` sections 5 and 6 and to a first gated run. Do not run
   that runbook's host-provisioning steps (its shared baseline and its app-host isolation steps) on this host: the `appt1` playbook applies
   `host_baseline`, `egress_nat` and `deploy_tooling`, which install the same files, and a hand copy
   would be a second writer of them. What the page needs before its Part 1: steps 1 to 5 of this
   section done, the gateway proof of main runbook step 7 passed, and shared-infra's `appt1` playbook
   merged with its tenant roles. What it needs before its Part 4: `10.20.1.201` in
   `ci_jump_destinations` in `ansible/owner_vars/edget.yml`, merged and applied to `edge-t`. Good is
   that page's Part 5: a gated plan whose row for `app-t1` reads `clean`.

   The tenant containers' confinement of `RUNBOOK-provision-host.md` section 6 is not part of this
   step. The `appt1` playbook applies `deploy_tooling` as class `app` with the standard variant and
   the tenant ring's database host, which installs the container isolation policy (the DOCKER-USER
   rules, the program and its watch timer) on `app-t1`. The policy is not installed by this step.

7. **Remove the leftover public IPv6 address**, only after the private path has been proven on its
   own, below. The public IPv6 address is the way back in if the private path fails, so this step
   proves the private path first and deletes second.

   **Prove the private path on its own.** `app-t1` has no public IPv4 address (case B, as the Console
   showed), so an IPv4 reply from the internet can only have come
   back through `edge-t`'s masquerade. Both commands go through `edge-t` to the private address
   and name no public address of `app-t1`, and neither uses IPv6. The first reaches the host over SSH
   by its private address and reads its default route:

   ```bash
   ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@${EDGET_IPV4}" root@10.20.1.201 'hostname; ip -4 route show default'
   ```

   Good is `app-t1`, then one line starting `default via`. No output, a timeout, or no `default`
   line is a stop: leave the IPv6 address alone and go back to steps 5 and 6.

   The second, from `app-t1`, makes an outbound fetch forced over IPv4, so it can only leave by the
   gateway (the NAT path through `edge-t`), and says what it got back:

   ```bash
   ssh -i ~/.ssh/id_ed25519_hetzner -o ProxyCommand="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@${EDGET_IPV4}" root@10.20.1.201 'curl -4 -fsS --max-time 20 -o /dev/null -w "%{http_code}\n" https://api.github.com/zen'
   ```

   Good is exactly `200`. A `curl:` error, a timeout or any other number is a stop: the gateway is
   not proven for this host, so leave the IPv6 address alone and go back to main runbook step 7
   (`RUNBOOK-edget-gateway-proof.md`).

   **This deletion is irreversible.** Deleting a primary IP gives its address back to Hetzner for
   good. The address `app-t1` has now is gone: the same address cannot be got back, and a new
   primary IP would be a different address. Run what follows only when both commands above gave
   the good answer, and not before.

   The leftover address is the host's only primary IP, and its id is read from the server:

   ```bash
   APPT1_LEFTOVER_IPV6_ID=$(hcloud server describe "${APPT1_SERVER_ID}" -o format='{{.PublicNet.IPv6.ID}}')
   ```

   ```bash
   hcloud primary-ip describe "${APPT1_LEFTOVER_IPV6_ID}" -o format='{{.Type}} {{.AssigneeID}}{{"\n"}}'
   ```

   Good is `ipv6` and the number in `${APPT1_SERVER_ID}`; anything else is a stop, and nothing has
   been deleted yet. Then, as for `db-t1` in main runbook step 9 (it holds no data yet): shut down,
   check `off`, unassign, delete, power on.

   ```bash
   hcloud server shutdown "${APPT1_SERVER_ID}"
   ```

   ```bash
   hcloud server describe "${APPT1_SERVER_ID}" -o format='{{.Status}}{{"\n"}}'
   ```

   Expect `off` (ask again until it is): an address cannot be unassigned from a running server. If
   it will not stop, use `hcloud server poweroff "${APPT1_SERVER_ID}"`: `app-t1` holds no data yet.

   ```bash
   hcloud primary-ip unassign "${APPT1_LEFTOVER_IPV6_ID}"
   ```

   The next command is the irreversible one:

   ```bash
   hcloud primary-ip delete "${APPT1_LEFTOVER_IPV6_ID}"
   ```

   ```bash
   hcloud server poweron "${APPT1_SERVER_ID}"
   ```

   Good is `0 0` from this:

   ```bash
   hcloud server describe "${APPT1_SERVER_ID}" -o format='{{.PublicNet.IPv4.ID}} {{.PublicNet.IPv6.ID}}{{"\n"}}'
   ```

   Then run the two probe commands above again, once the server is back (give it a minute). The same
   `app-t1` and `default via` line, and `200`, show the private path answering with no public address
   left. If either fails now, the server has no public address to fall back on: use the Console's
   server page (its **Console** button) and hand back the output.

8. **Converge, through CI.** Only after step 7 has given `0 0`. An agent opens a signed pull request
   that changes one line of `hetzner/tenants/Pulumi.production.yaml`: `stage: import` under
   `appt1Adopt` becomes `stage: converge`. You merge it, then read and approve the apply exactly as
   step 4 describes. Good in the plan summary is `update` steps on the `app-t1` server only, and the
   fields they change are protection and labels: nothing for the network or the public interface,
   no `replace`, no `delete`, nothing on `edge-t` or `db-t1`. Anything else is a stop: press
   **Reject** and hand back the summary. Leave `stage: converge` set for the life of the host.
   Undo: set the line back to `import` in another pull request; protection and labels are the only
   changes to take back.

9. **Prove nothing is left to change.** After the step 8 apply is green, bring your checkout of
   `shared-infra` to the merged `main` and run main runbook step 11's two read-only commands in
   `hetzner/tenants`, `pulumi preview --diff` and `pulumi refresh --preview-only`. Good is no
   changes from both, for `app-t1`, `db-t1`, `edge-t` and the addresses. The stack file already
   holds `appt1Enabled`, `appt1DeployPublicKey` and `appt1Adopt` at `stage: converge`, because steps 4
   and 8 were merged, so nothing is recorded by hand at the end. Do not run `pulumi config set`
   here: a value set in the working copy is not what CI plans.

As for `db-t1` (main runbook step 10), `hold-no-inbound` is not detached from `app-t1`, and the stack attaches no
firewall to it. The final delete of `hold-no-inbound` is not part of this series.

## micros1

`micros1` is the private host for the storage gateway and our later internal services. The owner
made it by hand in the Console on 5 Dec 2026, in the `tenants` project: one CX23 in `nbg1` on
Debian 13, named `micros1`, with the same registered SSH key as the other three, no volume, no
IPv4 address and one public IPv6 address. It is declared in `hetzner/tenants.ts` behind
`micros1Enabled`, which the stack file sets, with `micros1Adopt` at `stage: import`, so the stack
imports the server by id and never creates or replaces it. Its register address is `10.20.1.202`
(`TENANTS_RESERVED_HOST_IPS.micros1`), its type is CX23 and its location is `nbg1`. It is adopted
the same way as `app-t1`, with the same `adopt` argument on the same `Host`.

### Its console state is case B

The server's id is in `Pulumi.production.yaml` as `micros1Adopt.serverId`. Its console state is
**case B**: no IPv4 address, one public IPv6 address and nothing else public, attached to no
network and to no volume. The public address is not written down anywhere in this repository:
every command below reads it from Hetzner. Where the steps below read `MICROS1_SERVER_ID`, paste
that id.

What is code and what is the owner's:

- **Code, in the change that carries this section.** The register address, the `Host` declaration
  with its network at `10.20.1.202` declared on the server (`hetzner-host/host.ts` attaches a
  private-only host's network inline), the `micros1` firewall, the adopt id and the deploy public
  key. At `stage: converge` the stack compares the live network attachment with that declaration,
  so a hand attachment at any other address plans an update. The host's playbook, its trust file
  and its enrolment rows are not in that change: step 6 says why.
- **An agent's.** The two pull requests that change `Pulumi.production.yaml` (steps 4 and 8). An
  agent never connects to the server, never reads the Console and never approves an apply.
- **The owner's.** Every command below, the merge of each stack change and the approval of each
  apply. The import stage ignores `networks` on a private-only host (`hetzner-host/README.md`,
  "Two stages"), and the bootstrap needs the private path, so the first attachment is a hand step,
  as in main runbook step 9.

### The steps, in this order

This section's steps are numbered 1 to 9. Every other step number below is written "main runbook
step N" and means a numbered section of this file above this one (`## 0.` to `## 11.`).

Run main runbook step 0 first, for the `tenants` context. The stops are those of main runbook
steps 2 and 5: any answer other than the one expected is a stop. The shell variables below live in
the terminal that set them: in a new terminal, run step 1's reads again.

1. **Read the ids, and check the case.** Paste `micros1`'s id, and `edge-t`'s, which step 5 reaches
   `micros1` through:

   ```bash
   read -r MICROS1_SERVER_ID
   ```

   ```bash
   read -r EDGET_SERVER_ID
   ```

   `edge-t`'s public address, as main runbook step 3 reads it:

   ```bash
   EDGET_IPV4=$(hcloud server describe "${EDGET_SERVER_ID}" -o format='{{.PublicNet.IPv4.IP}}')
   ```

   The public IPv4 address SSH to `edge-t` is accepted from, as in main runbook step 3. Step 5 needs
   it only if `bootstrap-ssh-edge-t` has been removed, and reading it now means no variable is unset
   there:

   ```bash
   read -r OWNER_IPV4
   ```

   ```bash
   case "${OWNER_IPV4}" in ''|*[^0-9.]*) echo "not an IPv4 address: ${OWNER_IPV4}"; false;; esac
   ```

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{.Name}} {{.ServerType.Name}} {{.Datacenter.Location.Name}} {{len .PrivateNet}} {{len .Volumes}} {{.PublicNet.IPv4.ID}}{{"\n"}}'
   ```

   Good is `micros1 cx23 nbg1 0 0 0`: the name, the type and the location the stack declares, no
   network, no volume and no IPv4 address. A `1` in the fourth place means the server is already on
   the network: skip step 2, and read its address as step 2 does. Anything else is a stop: the
   stack declares exactly those three, and a server that differs would plan a replace. Then the
   firewalls on the server must be `hold-no-inbound` alone. The first command lists the ids of the
   firewalls the server carries, the second is `hold-no-inbound`'s id, and good is the same single
   id from both:

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{range .PublicNet.Firewalls}}{{.Firewall.ID}}{{"\n"}}{{end}}'
   ```

   ```bash
   hcloud firewall describe hold-no-inbound -o format='{{.ID}}{{"\n"}}'
   ```

   If the server carries no firewall, it is open on its public IPv6 address: attach
   `hold-no-inbound` in the Console before anything else, and ask again.

2. **Attach it to the network at the register address.** Works on a running server:

   ```bash
   hcloud server attach-to-network "${MICROS1_SERVER_ID}" --network tenants --ip 10.20.1.202
   ```

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{range .PrivateNet}}{{.IP}}{{"\n"}}{{end}}'
   ```

   Good is exactly `10.20.1.202`. Any other address is a stop: detach it in the Console and ask again.
   Undo: `hcloud server detach-from-network "${MICROS1_SERVER_ID}" --network tenants`. Nothing else
   is changed on the server, and the stack does not know about the attachment until step 8.

3. **Check the deploy key.** The owner made the key already: its public half is in the stack file
   as `micros1DeployPublicKey`, and its private half stays on the workstation and is never pasted
   anywhere. Paste the path of the private key file you made, then prove it is the key the stack
   carries. Run this in `shared-infra`, at the merged `main`:

   ```bash
   read -r MICROS1_DEPLOY_KEY_FILE
   ```

   ```bash
   grep -c -F "$(ssh-keygen -y -f "${MICROS1_DEPLOY_KEY_FILE}" | cut -d' ' -f2)" hetzner/tenants/Pulumi.production.yaml
   ```

   Good is `1`. `0` means the file is not the key in the stack file: stop and find the right file,
   because a host bootstrapped with another key cannot be reached by the deploy key the stack
   records. An `ssh-keygen` error is a wrong path.

4. **First apply, at `stage: import`, through CI.** There is no command to run. The first deploy of
   a stack change that adopts a server is the owner's, so three things are yours, in this order:

   - **Merge the stack change.** It is the pull request that sets `micros1Enabled`,
     `micros1ServerType`, `micros1DeployPublicKey` and `micros1Adopt` at `stage: import` in
     `hetzner/tenants/Pulumi.production.yaml`. The merge starts a run of the `CI` workflow
     (`ci.yml`) in `branchLeft/shared-infra`.
   - **Read the plan.** Open that run from the merge commit's checks. The job `Plan (hetzner tenants,
pulumi preview)` has finished and its summary, titled `Hetzner tenants plan — read before
approving the apply`, holds the plan as JSON. Read the `op` and `urn` of each entry in `steps`.
     Good is: one `import` whose `urn` ends `hcloud:index/server:Server::micros1`, one `create` of the
     `branchleft:hetzner:Host` component (a Pulumi grouping, no Hetzner API call), one `create` whose
     `urn` ends `hcloud:index/firewall:Firewall::micros1-firewall` (declared, never attached), and
     every other entry, if the summary lists any, `same`. A `create` of a server, any `replace` or
     `delete`, any primary IP, any volume, any attachment, or an import warning is a stop: a replace
     of this server destroys the server you made. The plan job also runs the delete guard
     (`scripts/assert-no-hetzner-deletes.py`) and fails on a delete, so a red plan job is a stop and
     nothing is waiting for you.
   - **Approve the apply.** On the run's page press **Review deployments**, tick `production`,
     write nothing, and press **Approve and deploy**. To refuse, press **Reject** in the same
     dialog and hand back the summary. The job `Apply (hetzner tenants, pulumi up)` then re-reads
     the plan, runs the delete guard again and applies. Good is that job green. The server's cost
     (about €5.49 a month) is already running: it is the cost of the server you made, not of this
     apply.

   The apply puts `micros1` into the stack's state and creates the `branchleft:hetzner:Host` component
   and one firewall; it changes nothing on the server. Undo: "Rolling an adopted host back out of the stack" below.

5. **Bootstrap it through `edge-t`.** Main runbook step 9's "Case A and B: bootstrap db-t1" block (its
   two `ssh` commands), with three substitutions and no others: the address `10.20.1.202` for
   `10.20.1.200`, `HOST_NAME=micros1` for `HOST_NAME=db-t1`, and the public file of the deploy key
   from step 3 (the file at `${MICROS1_DEPLOY_KEY_FILE}` with `.pub` added) for the `db-t1` key. It
   uses `EDGET_IPV4`, set in step 1 of this section. If main runbook step 11
   has already removed `bootstrap-ssh-edge-t` (`hcloud firewall list`), the workstation cannot reach
   `edge-t`: first run main runbook step 3's `hcloud firewall create`, `add-rule` and
   `apply-to-resource` commands, which use `OWNER_IPV4`, set in step 1 of this section, and after step 7
   of this section run main runbook step 11's two commands that detach and delete it again. Good is
   `bootstrap ok`, with the `apt-get` lines having succeeded through the gateway.

6. **Enrolment is a separate change, and nothing here waits on it.** The gated Ansible run needs a
   `micros1` playbook, trust file and enrolment rows in `shared-infra`, `10.20.1.202` in
   `ci_jump_destinations` in `ansible/owner_vars/edget.yml`, and a `micros1` section in
   [`ansible-enrol-host-for-ci-runbook.md`](https://github.com/branchLeft/ghost-platform-docs/blob/main/ansible-enrol-host-for-ci-runbook.md)
   in `ghost-platform-docs`. The section exists: it is `## Host section: micros1` (Steps M0.1 to M3.3,
   then Parts 0 to 5 of that page). The playbook `ansible/playbooks/micros1.yml`, the trust file
   `ansible/trust/micros1.yml` and the host's role list `ansible/checks/host_roles/micros1.yml`
   also exist. Still missing: `10.20.1.202` in `ci_jump_destinations` in `ansible/owner_vars/edget.yml`
   (it holds `10.20.1.210`, `.200` and `.201`). The gated run waits on that line and on the
   enrolment steps. Do not run that
   page's host steps for this host, and do not install the storage gateway or any service by hand:
   the roles install the same files, and a hand copy would be a second writer of them. Good is
   nothing to do here today. Steps 7 to 9 do not depend on it.

7. **Remove the leftover public IPv6 address**, only after the private path has been proven on its
   own, below, and only before any service runs on the host: the shutdown below interrupts it. The
   public IPv6 address is the way back in if the private path fails, so this step proves the private
   path first and deletes second.

   **First, look (read only; it changes nothing).** Check that main runbook step 11 has run, so the
   temporary SSH firewall is gone, and which firewall `micros1` carries:

   ```bash
   hcloud firewall list
   ```

   Good is no row named `bootstrap-ssh-edge-t`. If that row is still there, main runbook step 11 has
   not run: stop here, and do not go on to the probes below.

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{range .PublicNet.Firewalls}}{{.Firewall.ID}}{{"\n"}}{{end}}'
   ```

   Good is the one ID step 1 read for `hold-no-inbound`, and no other line. Any other firewall ID is a
   stop: leave the IPv6 address alone and say which ID it is.

   **Prove the private path on its own.** `micros1` has no public IPv4 address (case B, as the Console
   showed), so an IPv4 reply from the internet can only have come
   back through `edge-t`'s masquerade. Both commands go through two hops, `edge1` then `edge-t`, to the
   private address, as the enrolment route does (`ansible-enrol-host-for-ci-runbook.md`, micros1 step
   M0.1). After main runbook step 11 the workstation cannot reach `edge-t` directly (its SSH is refused
   there; `edge1` is accepted), so a single hop through `edge-t` no longer works. Neither command names
   a public address of `micros1`, and neither uses IPv6. Read `edge1`'s public IPv4 first, with the
   value it has in the Console or in your own notes for `edge1`:

   ```bash
   read -r EDGE1_IPV4
   ```

   The first reaches the host over SSH by its private address and reads its default route:

   ```bash
   ssh -i ~/.ssh/id_ed25519_hetzner -J root@${EDGE1_IPV4},root@${EDGET_IPV4} root@10.20.1.202 'hostname; ip -4 route show default'
   ```

   Good is `micros1`, then one line starting `default via`. No output, a timeout, or no `default`
   line is a stop: leave the IPv6 address alone and go back to steps 2 and 5.

   The second, from `micros1`, makes an outbound fetch forced over IPv4, so it can only leave by the
   gateway (the NAT path through `edge-t`), and says what it got back:

   ```bash
   ssh -i ~/.ssh/id_ed25519_hetzner -J root@${EDGE1_IPV4},root@${EDGET_IPV4} root@10.20.1.202 'curl -4 -fsS --max-time 20 -o /dev/null -w "%{http_code}\n" https://api.github.com/zen'
   ```

   Good is exactly `200`. A `curl:` error, a timeout or any other number is a stop: the gateway is
   not proven for this host, so leave the IPv6 address alone and go back to main runbook step 7
   (`RUNBOOK-edget-gateway-proof.md`).

   **This deletion is irreversible.** Deleting a primary IP gives its address back to Hetzner for
   good. The address `micros1` has now is gone: the same address cannot be got back, and a new
   primary IP would be a different address. Run what follows only when both commands above gave
   the good answer, and not before.

   The leftover address is the host's only primary IP, and its id is read from the server:

   ```bash
   MICROS1_LEFTOVER_IPV6_ID=$(hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{.PublicNet.IPv6.ID}}')
   ```

   ```bash
   hcloud primary-ip describe "${MICROS1_LEFTOVER_IPV6_ID}" -o format='{{.Type}} {{.AssigneeID}}{{"\n"}}'
   ```

   Good is `ipv6` and the number in `${MICROS1_SERVER_ID}`; anything else is a stop, and nothing has
   been deleted yet. Then, as for `db-t1` in main runbook step 9 (it holds no data yet): shut down,
   check `off`, unassign, delete, power on.

   ```bash
   hcloud server shutdown "${MICROS1_SERVER_ID}"
   ```

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{.Status}}{{"\n"}}'
   ```

   Expect `off` (ask again until it is): an address cannot be unassigned from a running server. If
   it will not stop, use `hcloud server poweroff "${MICROS1_SERVER_ID}"`: `micros1` holds no data yet.

   ```bash
   hcloud primary-ip unassign "${MICROS1_LEFTOVER_IPV6_ID}"
   ```

   The next command is the irreversible one:

   ```bash
   hcloud primary-ip delete "${MICROS1_LEFTOVER_IPV6_ID}"
   ```

   ```bash
   hcloud server poweron "${MICROS1_SERVER_ID}"
   ```

   Good is `0 0` from this:

   ```bash
   hcloud server describe "${MICROS1_SERVER_ID}" -o format='{{.PublicNet.IPv4.ID}} {{.PublicNet.IPv6.ID}}{{"\n"}}'
   ```

   Then run the two probe commands above again, once the server is back (give it a minute). The same
   `micros1` and `default via` line, and `200`, show the private path answering with no public address
   left. If either fails now, the server has no public address to fall back on: use the Console's
   server page (its **Console** button) and hand back the output.

8. **Converge, through CI.** Only after step 7 has given `0 0`. An agent opens a signed pull request
   that changes one line of `hetzner/tenants/Pulumi.production.yaml`: `stage: import` under
   `micros1Adopt` becomes `stage: converge`. You merge it, then read and approve the apply exactly as
   step 4 describes. Good in the plan summary is `update` steps on the `micros1` server only, and the
   fields they change are protection and labels: nothing for the network or the public interface,
   no `replace`, no `delete`, nothing on `edge-t`, `db-t1` or `app-t1`. Anything else is a stop: press
   **Reject** and hand back the summary. Leave `stage: converge` set for the life of the host.
   Undo: set the line back to `import` in another pull request; protection and labels are the only
   changes to take back.

9. **Prove nothing is left to change.** After the step 8 apply is green, bring your checkout of
   `shared-infra` to the merged `main` and run main runbook step 11's two read-only commands in
   `hetzner/tenants`, as that step gives them. Good is no changes from both, for `micros1`,
   `app-t1`, `db-t1`, `edge-t` and the addresses. The stack file already holds `micros1Enabled`,
   `micros1DeployPublicKey` and `micros1Adopt` at `stage: converge`, because steps 4 and 8 were
   merged, so nothing is recorded by hand at the end. Do not set a config value by hand here: a
   value set in the working copy is not what CI plans.

As for `db-t1` (main runbook step 10), `hold-no-inbound` is not detached from `micros1`, and the
stack attaches no firewall to it.

## If something goes wrong

- **A preview proposes to replace or delete a server or address.** Do not apply. The
  adopt config is what stops a replacement, so a replace means a field outside the
  ignored set differs: hand back the output.
- **A preview proposes to create a server.** The adopt config for that host is
  missing or misspelled. Do not apply.
- **A CI plan for `app-t1` shows anything the step does not list.** Press **Reject** on the
  `production` deployment of that run: nothing is applied, and the stack file on `main` stays as
  merged. Hand back the plan summary; an agent opens the correcting pull request.
- **An apply fails part-way.** The imports are in state and are harmless; re-run
  `pulumi preview --diff` and read it again. Do not detach `hold-no-inbound` on the
  strength of a failed apply.
- **The stack's firewall is not on a public server whose hold you were about to detach.**
  Do not detach. A public server with no firewall is open to the internet. A private-only
  host (`db-t1`, `app-t1`) has no public interface, so a firewall is neither needed nor
  possible on it: `hold-no-inbound` stays attached to it, and the owner never detaches it.
- **Rolling an adopted host back out of the stack.** `pulumi state delete` on the
  server and its addresses leaves the servers as they are in the Console. Do that
  rather than removing the adopt config, which would plan to create duplicates.
