# Comments moved from `statusIncidents.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `function driveTestComponent(ticks: number, failFrom?: number, failUnt...`)

```text
Stands in for the probe runner: one result every INTERVAL seconds from T0.
Ticks in [failFrom, failUntil) fail; with no failure window the target is healthy.
No network is touched; the TEST component's URL is only named, never requested.
```
