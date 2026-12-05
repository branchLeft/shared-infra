# Comments moved from `stateGateway.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const named = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({`)

```text
The registry entry with the two values this repository does not hold (the
gateway host's address and the state listener's port) filled in by a
stand-in. The stand-in is `app1` on an unused port: the real host is not in
the address plan yet, and this test must not invent an address for it.
```
