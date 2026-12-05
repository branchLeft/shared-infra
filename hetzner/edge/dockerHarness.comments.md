# Comments moved from `dockerHarness.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export async function sweepStaleContainers(`)

```text
Remove the containers a dead run left behind. A run killed by SIGKILL never removes a
container it created and did not start, so the leftover is found by its prefix and
by its pid: a container whose pid is still alive belongs to another run and is left
alone. Never throws; what it could not remove is returned, not hidden.
```
