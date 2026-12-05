# Comments moved from `hetznerHost.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `type Created = { type: string; name: string };`)

```text
`@branchleft/hetzner-host` is a `link:` dependency with its own copy of
`@pulumi/pulumi`, so this test is the one place that checks `Output` interop
across the two copies. The reasoning is in hetznerHost.test.md beside it.
```
