# Comment narrative for `test_edge_firewall_single_home.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-19)

```text
Check that the estate's masquerade and its forwarding sysctl each have one home on a host, and
that edge1 alone applies the role that holds them there.

The masquerade used to be an iptables rule inserted by the NAT reconciler. On edge1 it is now a
rule in the `ip branchleft_edge_nat` table that the `edge_firewall` role loads, and the reconciler
(`egress_nat`'s `branchleft_nat.py`) reads that table: when it holds a masquerade the reconciler
inserts none and writes no sysctl drop-in. On every host without the role's table (the edget
gateway) the reconciler keeps doing both, as it always did. Two homes on one host would be two
masquerades for the same traffic, or one that a later change removes while the other keeps the
checks green. The forwarding sysctl is the same: the role writes the drop-in and sets the running
value, and the reconciler writes it only where the role's table is not loaded.

The role's variables are edge1's alone: `HOST_PLAY_VARS` in the owner-only checks pins them, so
the enforce flip is an owner-merged change and no other host can carry the role's input filter.

Red then green: make the reconciler masquerade whether or not the role's table is loaded, or write
`/etc/sysctl.d/99-branchleft-nat.conf` from another role, or set `edge_firewall_enforce` in
another playbook, and a test below fails.
```

## Block 2 (source lines 162-167)

```text
Whether every call of `callee` in the file sits in the `else` of `if role_owns_nat:`.

A call that sat anywhere else would run on a host where the role's table is the home, and
the reconciler would then be a second home. At least one such call must exist, so a rename
that made the scan find nothing is a failure and not a pass.
```
