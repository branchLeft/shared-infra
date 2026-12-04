# Comment narrative for `tenants_state_rewrap.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 327-336)

```text
The Terraform bridge keeps a record next to a resource's outputs under this key (the
pulumi-terraform-bridge `reservedkeys.RawStateDelta`): how to turn the Pulumi property map
back into the provider's raw state. It is derived from the other outputs, never holds a
value the provider does not also hold in them, and the bridge itself says what to do when
it is wrong: "try removing the key and run Pulumi again". Without it the bridge decodes
the state the way it did before the key existed. Some of its entries come out wrapped as
secrets (null-valued properties, a datacenter name, an IP network), which this route cannot
carry past a lost passphrase. A ciphertext anywhere under the key drops the whole key from
that resource's `outputs`: a delta with one entry missing would read as "no change needed"
for that property, which is not the same record.
```

## Block 2 (source lines 558-570)

```text
`(count per op, problems)` for a `pulumi preview --json` or refresh-preview document.

Only `same` steps are allowed, plus the `read` of a StackReference (the
program always reads its estate reference). Any other step is named by its
operation and resource type, never by id.

With `old_urns` (the URNs of the checkpoint before the rewrite) the plan may also
hold a `create` or an `import` of a URN absent from that checkpoint: that is the
program declaring a resource the state never held, which a rewrite cannot cause.
A step of any kind but `same` for a URN the checkpoint holds is a problem, and so is
an old resource the plan does not list as `same`. A plan lists sames only when it is
made with `--show-sames`; without it only the root stack shows.
```
