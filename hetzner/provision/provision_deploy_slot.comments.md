# Comment narrative for `provision_deploy_slot.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-17, module docstring body)

```text
Run by hand on the app host itself (as root, once per stack whose repository
deploys to this host, before that repository's first deploy):

    provision_deploy_slot.py --public-key-file blog.pub blog
    provision_deploy_slot.py --revoke blog
    provision_deploy_slot.py --list-slots

The forced command removes the stack name instead of checking it, so a slot
key can restart its own stack and no other. The reasons, the five properties
the script holds and the residual are in provision_deploy_slot.md, "Module
overview".

Exit 0 on success, 1 on any refusal or failure, 2 on usage error.
```

## Block 2 (source lines 172-180, slot_line docstring body)

```text
`restrict` is the whole-set deny with nothing added back, exactly as the
host-level entry carries it; the forced command is what this adds. Both
interpolated values are already constrained to character sets with no
quote, space or newline in them, and the assertion below is here because
that is a property of two regexes in this file rather than of anything at
this line.
```

## Block 3 (source lines 200-214, reconcile docstring body)

```text
Every write path calls this **before** mutating anything, and the audit
path calls it as its whole job. That placement is what makes the guard
structural rather than a check somebody has to remember: after it passes,
every marked line in the file is explained by an entry in the register, so
re-rendering from the register is guaranteed to drop only lines a change to
the register accounts for. Before it passes, nothing is written at all.

A marked line the register cannot explain is therefore a refusal and not a
silent deletion. The marker is a plain last field with no namespace, so an
unmanaged key whose comment happens to end in one lands here -- and on this
estate the unmanaged key is the host-level one every platform deploy to the
host goes through.
```

## Block 4 (source lines 246-254, assert_key_is_unused docstring body)

```text
sshd stops at the first authorized_keys line the presented key matches, so
a key installed twice resolves to exactly one of them, always the same one.
Both forms of that are a silent privilege transfer rather than a duplicate:
a key held by two slots gives the loser's repository code execution in the
winner's container, and a key shared with an unmanaged entry keeps the
unmanaged entry's reach while the register reports a scoped slot.
```

## Block 5 (source lines 408-415, harden_deploy_paths docstring body)

```text
cloud-init creates it owned by `deploy`, which is the ordinary shape for a
login account and the wrong one here. Recursive because ownership of the
directory is not the only reach: bash sources `~/.bashrc` for the
non-interactive `$SHELL -c` a forced command runs under, so one writable
dotfile pre-empts every slot key on the host.
```

## Block 6 (source lines 540-547, list_slots docstring body)

```text
Read-only, and the three checks are the point of it. The register must
explain every marked line (`reconcile`), no key may hold two slots, and the
deploy home must still be root-owned -- that last one because the ownership
is a property nothing else re-asserts and a single `chown -R` undoes it
while leaving every slot in place and every deploy working.
```
