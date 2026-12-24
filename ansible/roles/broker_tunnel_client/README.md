# broker_tunnel_client

This role holds ops1's half of the broker tunnel: one supervised `ssh -N` that ops1 dials to
demo1, carrying one local forward from `127.0.0.1:18090` on ops1 to the demo broker on demo1's
`127.0.0.1:8090`. The control plane's broker client (`controlPlaneDemoBroker.ts` in
`branchLeft/ghost-platform`) dials the local end.

The transport is the owner's ruling `control=a` of 28 Sep 2026: ops1 reaches the broker through an
SSH tunnel, and port 22 on demo1 is open to edge1's address only. ops1 has no public address and
leaves the estate through edge1's NAT, so it arrives from the one address demo1's firewall allows.
ops1 initiates every connection; the demo host never dials in.

demo1's half is in the `demo1_build` role: the `brokertunnel` account, with no shell, whose one key
carries `restrict,port-forwarding,permitopen="127.0.0.1:8090"`, and an sshd `Match` block that sets
each restriction again. The grant is stated once, in ghost-platform's
`demo-host/provision/render_broker_tunnel.py`, which also proves it against a real sshd.

This README follows the order the standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role:

1. Checks its two inputs (Interface): both set or both empty, a public IPv4 address and one
   ed25519 host key with no comment. A wrong value stops the run before anything is written.
2. Checks that `/etc/branchleft` is root's and that no one else can change it (`host_inputs` makes
   it, first in the play).
3. Makes `/etc/branchleft/broker-tunnel` (root's, `0700`).
4. Makes the tunnel's ed25519 keypair there with the host's `ssh-keygen`, once. An existing key is
   never replaced. The private half never leaves the host, and no task reads it.
5. Installs `branchleft-broker-tunnel.service`.
6. With both inputs set, writes `demo1.conf` (the ssh client configuration) and `known_hosts`
   (demo1's pinned key under the alias `demo1`). With both empty it writes neither and says
   "Broker tunnel NOT configured" in a visible line: a stated skip (ANS-10), not a pass.
7. Enables the unit, starts it once the configuration and key are there, and restarts it when the
   unit or either file changed.
8. With `broker_tunnel_client_container_bind_address` set, and only then, makes the trial broker
   network and the rule that keeps it to one interface (see "The trial broker network" below).

What it does not do, each on purpose:

- It never reads, hashes, copies, prints or removes the private key.
- It does not change demo1, open a port or add a firewall rule.
- It does not install `ssh`.
- It does not point the control plane at the tunnel; the control plane's configuration does that.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the two inputs. On ops1 both are in
[`owner_vars/ops1.yml`](../../owner_vars/ops1.yml). Empty text leaves the tunnel unconfigured.

| Variable                                      | Default | Meaning                                                                                         |
| --------------------------------------------- | ------- | ----------------------------------------------------------------------------------------------- |
| `broker_tunnel_client_demo1_address`          | none    | demo1's public IPv4 address                                                                     |
| `broker_tunnel_client_demo1_host_key`         | none    | demo1's `ssh-ed25519 <base64>` host key, no comment                                             |
| `broker_tunnel_client_container_bind_address` | none    | Optional second forward: the trial broker network's gateway, `172.31.250.1`. Unset adds nothing |

The paths, the remote account, the destination and the local end are constants in `vars/main.yml`
and the unit file, not inputs: an inventory value cannot move them.

## The trial broker network

The demo lifecycle worker (`control_plane`) runs in a container, which cannot reach the tunnel's
`127.0.0.1` end. So, when the container bind address is set, the tunnel also listens on that one
address, and this role makes the network a container needs to reach it:

| What               | Value                                                                | Where                                              |
| ------------------ | -------------------------------------------------------------------- | -------------------------------------------------- |
| Docker network     | `branchleft-trial-broker`, `--internal`                              | `vars/main.yml`, made by `tasks/_trial_broker.yml` |
| Bridge interface   | `br-trialbk` (fixed name)                                            | the network's `com.docker.network.bridge.name`     |
| Subnet and gateway | `172.31.250.0/29`, `172.31.250.1`                                    | the network; the gateway is the bind address       |
| Rule               | `ip daddr 172.31.250.1 tcp dport 18090 iifname != "br-trialbk" drop` | `templates/trial-broker.nft.j2`                    |
| Rule unit          | `branchleft-trial-broker-rule.service` (oneshot, no `ExecStop`)      | `files/`                                           |
| Tunnel drop-in     | `Requires=` and `After=` the rule unit                               | `files/trial-broker.conf`                          |

- The rule is a table of its own, `inet branchleft_trial_broker`, hooked at input with priority
  `-300`, so it runs before Docker's own filter chains. Its file adds and deletes that one table in
  one transaction: nothing else on the host is flushed.
- The bind address must equal the gateway; the role refuses any other value before it writes.
- The tunnel's drop-in makes the tunnel fail to start without the rule (fail closed: no rule, no
  second listener).
- `nftables.service` never runs here. Its start would load `/etc/nftables.conf` (which begins with
  `flush ruleset`) and its stop flushes every table, Docker's included. This role's drop-in,
  `/etc/systemd/system/nftables.service.d/branchleft-never-runs.conf`, replaces its start with one that does
  nothing, leaves it no stop or reload, and requires `/etc/branchleft/nftables-never-runs`, which nothing creates.
  It is written and read by systemd before `nftables` is installed. A symlink mask is not used: the
  plan's path check allows one role per path, and `edge_firewall` owns that path on its own host.
- The role installs `nftables`. The network is read and made with `docker network inspect` and
  `docker network create` as argv, as the other roles run docker; no Docker library is needed on the
  host. Docker itself is `host_baseline`'s, unpinned, from Docker's stable channel.
- An existing network must match exactly (internal, bridge driver, the bridge name, subnet and
  gateway): a difference refuses the run and names it. A daemon error other than "not found" refuses
  too. In check mode a missing network is reported as one that would be made.
- The handler order is deliberate. The trial tasks never flush handlers: a flush would run the
  tunnel's restart before a fresh host has its unit. The rule is loaded by a task before the unit
  step's flush restarts the tunnel.
- Nothing here runs when the bind address is unset. Unsetting it later leaves the network, rule and
  drop-in in place; removing them is a separate change.

Only `control_plane`'s worker unit joins the network. The name is pinned equal in two tests: this
role's `tests/unit/test_trial_broker.py` holds that no other unit, drop-in, compose file or template
under `ansible/` names it, and `control_plane`'s `tests/unit/test_trial_broker_network.py` holds the
worker's unit to the same name.

## The keys, and how each reaches the other host

No step is typed on a host. The delivery's look (`ansible/tools/look/facts.json`) prints two public
values in the plan or drift run that follows the apply:

| Look fact                       | What it is                  | Where it is set                                              |
| ------------------------------- | --------------------------- | ------------------------------------------------------------ |
| `ops1-broker-tunnel-ssh-public` | The public half made here   | `demo1_build_tunnel_ops1_public_key`, `owner_vars/demo1.yml` |
| `demo1-ssh-host-key`            | demo1's own sshd public key | `broker_tunnel_client_demo1_host_key`, `owner_vars/ops1.yml` |

Both are set by pull request, and the next gated apply delivers them. A swapped value is caught by
the review of that change against the run's look line, and by the plan, whose diffs show the key
that would be written. If the private key is ever lost, the role makes a new one, demo1 refuses it
until its public half is set again, and the tunnel stays down until then.

## What the path is

The unit runs `ssh -F /etc/branchleft/broker-tunnel/demo1.conf -N demo1`. The configuration holds:

- `LocalForward 127.0.0.1:18090 127.0.0.1:8090`, and, only when the container bind address is set, one
  more `LocalForward` on that address to the same destination;
- `User brokertunnel`, `IdentityFile` of the role's key, `IdentitiesOnly yes`, `IdentityAgent none`,
  `PreferredAuthentications publickey`, `BatchMode yes`: one key is offered, and no agent or password;
- `StrictHostKeyChecking yes` against the role's `known_hosts`, `HostKeyAlias demo1`,
  `GlobalKnownHostsFile /dev/null`: a changed host key fails the unit instead of being trusted;
- `ExitOnForwardFailure yes`, `ServerAliveInterval 10`, `ServerAliveCountMax 3`: a link that goes
  silent is given up on in about thirty seconds, and a tunnel that cannot bind its end exits.

The unit has `Restart=always`, no start limit and a growing delay (`RestartSec=5`, `RestartSteps=6`,
`RestartMaxDelaySec=120`), the shape of the `spool_paths` unit.

## Failure behaviour

| Condition                                       | What the broker's callers see                                                         |
| ----------------------------------------------- | ------------------------------------------------------------------------------------- |
| Tunnel down (link lost, key refused, sshd gone) | Nothing listens on `127.0.0.1:18090`: the connection is refused at once, `unanswered` |
| A link that goes silent without closing         | The keepalive ends `ssh` in about thirty seconds, then as above                       |
| Tunnel up, broker down                          | demo1's sshd cannot open `127.0.0.1:8090` and closes the channel: `unanswered`        |
| Tunnel restored                                 | The unit restarts within its delay; the next call succeeds                            |

No call ever reaches another host instead: the forward has one destination on each side.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that version.
- `community.crypto`, from the `ansible` package the lock pins.
- Target: Debian 13 with systemd 254 or later (`RestartSteps`), `/usr/bin/ssh` and `ssh-keygen`.
- `/etc/branchleft` made by `host_inputs`, first on ops1.

## What it changes on a host

| Path                                                   | Owner | Mode   | What                             |
| ------------------------------------------------------ | ----- | ------ | -------------------------------- |
| `/etc/branchleft/broker-tunnel`                        | root  | `0700` | The directory of the files below |
| `/etc/branchleft/broker-tunnel/id_ed25519` and `.pub`  | root  | `0600` | The keypair, made once           |
| `/etc/branchleft/broker-tunnel/demo1.conf`             | root  | `0600` | The ssh client configuration     |
| `/etc/branchleft/broker-tunnel/known_hosts`            | root  | `0644` | demo1's pinned host key          |
| `/etc/systemd/system/branchleft-broker-tunnel.service` | root  | `0644` | The unit                         |

It also enables the unit.

With the container bind address set, it also writes these, and only then:

| Path                                                                       | Owner | Mode                | What                               |
| -------------------------------------------------------------------------- | ----- | ------------------- | ---------------------------------- |
| `/etc/branchleft/broker-tunnel/trial-broker.nft`                           | root  | `0600`              | The rule file                      |
| `/etc/systemd/system/branchleft-trial-broker-rule.service`                 | root  | `0644`              | The rule unit, enabled and started |
| `/etc/systemd/system/branchleft-broker-tunnel.service.d/trial-broker.conf` | root  | `0644`              | The drop-in                        |
| `/etc/systemd/system/nftables.service.d/branchleft-never-runs.conf`        | root  | `0644`              | Keeps nftables.service from running |

It also creates the Docker network `branchleft-trial-broker` (unless it exists and matches), and installs `nftables` behind that drop-in.

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/broker_tunnel_client
```

`molecule/default` runs the role with a documentation address and a test host key; the role makes
its own keypair, and the unit gets a stand-in command because the container has no demo1. It sets no
container bind address, so `verify` asserts that no trial broker file was written, and refuses a
private bind address that is not the gateway. The network and the table are not asserted there: that
needs a Docker daemon and netfilter, which the scenario's container does not have. `verify`
first scans the log of every earlier run of the scenario for a private key header, then reads back
the modes, the configuration's only forward, the pinned key, the user and the started unit, applies
the role again and requires the same public half, and runs the refusal cases: one input without the
other, a private address, an address with a second line, a host key with a comment and an RSA host
key. `tests/unit/test_broker_tunnel_key.py` holds that no task reads the private key.

## Limits

- The container has no demo1, so the tunnel is never connected here. That the forward reaches the
  broker and nothing else is proven against a real sshd by ghost-platform's
  `demo-host-broker-tunnel-ci.yml`; that it does so between ops1 and demo1 needs the live hosts.
- The local end is on ops1's loopback. A container reaches the broker through the container forward
  above, on the trial broker network's gateway, `172.31.250.1` (ops1's value is in owner_vars). Only
  the demo lifecycle worker joins that network.
- Whether Docker's default route stays on the stack's network for a container that joins both, and
  that the network's `--internal` flag holds on the live host, are checked on ops1 after the apply,
  not here: the scenario has no Docker daemon.

## Licence

PolyForm Shield 1.0.0.
