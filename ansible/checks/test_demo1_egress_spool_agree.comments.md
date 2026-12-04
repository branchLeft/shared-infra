# Comment narrative for `test_demo1_egress_spool_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
The demo1_egress_spool role and the rest of demo1's roles agree, and each path has one owner.

The role is the only owner of the egress program, its unit, the mail spool's Compose file, its
image pin file and the drain token path. The slot networks it lets the spool join are the slot
table of demo1_build, written separately. The playbook that applies the role does not apply
egress_nat to the demo host, whose containers must not reach the network, nor host_baseline,
which is the host's own step. It applies broker_deploy first, because demo1_build reads what that
role leaves behind. The cross-role
references are not allowed (ANS-12), so each copy stays and this test keeps them in step.
```

## Block 2 (source lines 65-69)

```text
Stop the check with a message.

Raises:
SpoolAgreeError: always, carrying the message.
```

## Block 3 (source lines 74-78)

```text
Return the parsed YAML of a file.

Raises:
SpoolAgreeError: when the file cannot be read as YAML.
```

## Block 4 (source lines 86-90)

```text
Return a YAML mapping.

Raises:
SpoolAgreeError: when the value is not a mapping.
```

## Block 5 (source lines 102-106)

```text
Return the text of every file of a role that runs on a host, in a fixed order.

The role's vendored copies of ghost-platform's files are left out: they are upstream's
text, held to their pins, and not the role's own statement of what it owns.
```

## Block 6 (source lines 120-124)

```text
Return the slot names demo1_build defaults to.

Raises:
SpoolAgreeError: when the default is not a list of bare digit strings.
```

## Block 7 (source lines 136-140)

```text
Return the names of the roles demo1's playbook applies, in order.

Raises:
SpoolAgreeError: when the playbook is not one play with a role list.
```

## Block 8 (source lines 152-156)

```text
Read every fact the roles and the playbook state about the spool and the egress policy.

Raises:
SpoolAgreeError: when a file the check reads is not in the expected shape.
```

## Block 9 (source lines 226-231)

```text
Return one line for each way the role README fails to state how the spool's image arrives.

The host never pulls, so the README is the one place the route is written. It must not say
the route is undecided, and it must name the primitive that loads the image and the tool that
gates it, or the route is a sentence nobody can act on.
```
