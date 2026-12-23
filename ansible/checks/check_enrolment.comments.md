# Comment narrative for `check_enrolment.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-6)

```text
Check the host playbooks under the gated pull.

Rules R0 to R12, and what each one does not see, are in ansible/checks/check_enrolment.md. A
failure names the rule and the file. This check catches a protected key set outside
its one file. It does not judge a role edit: nothing here gates one (see checks/check_enrolment.md).
```

## Block 2 (source lines 48-52)

```text
The variables of the ci_jump role that live in the repository. Every host that applies the role
carries all of them in its own owner_vars file, with its own address, destinations and keys. The
jump account's name is not among them: it is held out of this public repository, and reaches the
role only through the host's private inputs file (host_inputs row, key ci_jump_user), so an
owner_vars file that holds it is refused as an unknown key.
```

## Block 3 (source lines 66-71)

```text
The second ci_jump account, the spool account whose key opens the spool hosts' ssh port and
nothing else (the role's README, "The second account: spool"). Only edge-t carries it: ops1
reaches the tenants' spool hosts through edge-t, so edge1 has no second account and its
owner_vars file may not hold these keys. A host in SPOOL_JUMP_HOSTS must be a jump host. The
keys are optional in the file: with none the role's defaults leave the account switched off, and
the account's name is, as the first account's is, a host input and in no file here.
```

## Block 4 (source lines 82-86)

```text
The control plane's image pin, the value that moves the image ops1 runs. It is the one
key an owner file may leave out: without it the control_plane role keeps the image the deploy
wrapper last pinned, so allowing the key changes nothing until the owner sets it. That it is
NAME@sha256: and 64 hex digits is the role's pattern (control_plane_image_pattern), which
test_step_allowlist.py reads by name.
```

## Block 5 (source lines 103-107)

```text
The one input of the host_tls_identity role: the peer's public certificate, as PEM text, empty
until the owner has read it off the peer's host. It is public data. The role holds every shape
check (one certificate, self-signed, the use, the name, the lifetime), so only the type is read
here. The hosts that apply the role are exactly HOST_TLS_HOSTS, so a host cannot gain the role
without its value, nor the value without the role (_check_host_tls_hosts).
```

## Block 6 (source lines 115-119)

```text
The inputs of the mail_collector role, which only ops1 applies (its argument_specs). All are
public data: the sending credential is a root-only file the owner places, never a key here. Each
is optional, since an absent key leaves the role's own default, which keeps the collector off.
The role holds the shapes (image digest pattern, domain, host entries), so only the types are
read here: text, a list, a whole number, a bool.
```

## Block 7 (source lines 243-256)

```text
The play vars a host's playbook carries beside enrolled_host, pinned per host and exactly. The
owner merges every edit here, so the value is decided by this table and not by the playbook.
A host not in the table gets enrolled_host alone. deploy_tooling_host_class has no default in
the role (ANS-7), so a host that applies the role must name its class here, and a host of
class app must also name the policy variant the role expects its firewall chain to be. The
egress_nat role makes a host a NAT gateway only when egress_nat_gateway_enabled is true (a
bool, so the string "true" does not match), and a second gateway on one network loops that
network's egress. A network does not span hcloud projects, so the switch is on one host per
network: edge1 for the estate's network and edget (edge-t) for the tenants network, and no
other host. The edge_firewall role loads a host firewall and edge1's masquerade:
edge_firewall_nat_source is the estate subnet it masquerades and edge_firewall_enforce is the
default-drop switch, false (monitor mode) until the owner merges the one-line flip here and in
the playbook, so no pull and no other host can turn it on. R2 allows no `vars` on a role entry,
so these rows are their one home.
```

## Block 8 (source lines 349-355)

```text
What a parse gave, by loader and file text: the document, or the error message. The text is
the key because a rewrite in place keeps the path, the size and perhaps the mtime, and a
stale parse here would be a false green in a safety check; the same text parses the same
whichever path it was read from, so one parse serves every copy of the tree. _load hands out a
deep copy of the cached parse, so no caller can change what another gets. The cache has no
bound: it grows by one entry per distinct file text, which is fine for the test suite and
the one-shot command, and an accepted limit for any long-lived process that imports this.
```

## Block 9 (source lines 362-366)

```text
    The one YAML reader, for every rule, for R6 and for the README play-list check. The
    loader is the only difference: the README check passes _AnyTagLoader, the same reader with
    every tag accepted. A missing file is reported by its own rule, not here. An unparseable
    file is a finding under the caller's label. The file is read on every call; only the
    parse of a text already seen is skipped.
```

## Block 10 (source lines 889-895)

```text
    Shared by R2, R4, R5 and R10: the one name rule for playbooks/, trust/ and owner_vars/.

    Every entry that is not a directory is refused unless it is a link-free exact .yml placed
    where Ansible reads it, or one of the two README paths named exactly (owner_vars/ has
    none). A link is refused whatever its name, so the check never follows one. Any other
    name, case or depth is refused, so R6 reads every file the pull can load from these trees.
```

## Block 11 (source lines 203-224)

```text
    The mail spool's owner values on app-t1 (appt1): a switch, a digest and two texts, all optional.
    ops1 may also hold its path table. Only the types are read here; the role holds the shapes.
```
