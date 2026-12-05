# Comments moved from `configGuard.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const PROBE_PREFIX = 'zz-probe-';`)

```text
Refuses a bucket configuration that could lock something for longer than a
probe may, or that leaves a real bucket unprotected.

An object written under Compliance retention cannot be deleted by anyone,
and neither can the bucket that holds it, until the retention ends. So the
limits here are about what may be *declared*, not about what is written:

- a bucket named `zz-probe-` may lock for at most one day;
- Compliance mode exists only on a `zz-probe-` bucket;
- every other bucket sets `protect: true`.

The rules run over the final names, suffix included, and report every
violation in one message so one preview shows the whole list.
```
