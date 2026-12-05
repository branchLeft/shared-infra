# Comments moved from `estate.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const PROJECT = 'branchleft-hetzner-estate';`)

```text
What the estate program registers, read from the requests Pulumi's SDK sends
the engine — including the alias URNs, which the SDK's own mocks never pass
to `newResource`.

The monitor is told it does not support structured alias specs, so the SDK
resolves every alias to a full URN itself, children's inherited ones
included. The engine does the same resolution from specs in a real preview,
by the same rule (a child whose name starts with its parent's has that
prefix swapped for the parent's alias). Resolving it here is what lets a
test compare against the literal URNs in the production stack's state.

The config is the committed `estate/Pulumi.production.yaml`, not a copy, so
a key the program requires and the file lacks fails here rather than in the
CI plan job after a merge.
```

## Block 2 (above `function readStackConfig(): Record<string, string> {`)

```text
`Pulumi.production.yaml`'s `config:` block, in the one shape it uses:
`project:key: scalar`, or a key with no value followed by `- item` lines.
A shape this does not recognise throws rather than being skipped, so the
file cannot grow a key this test silently omits.
```
