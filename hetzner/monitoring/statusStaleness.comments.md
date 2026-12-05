# Comments moved from `statusStaleness.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/** The state a component shows on the page. UNKNOWN means "no curren...`)

```text
The public status page's staleness rule. Pure: the probe runner's last-report
time, the clock and the last probe reading go in, and one component's shown
state comes out. A page that shows green while its own checker has stopped
is wrong, so a component is UP or DOWN only while its runner's report is
fresh; otherwise the state is UNKNOWN. Nothing here touches a host.
```

## Block 2 (above `export function componentStatus(`)

```text
The shown state of one component: UP or DOWN from `lastProbeOk` while the
runner's report is fresh, else UNKNOWN. `lastReportAt` (null if never
reported) and `now` are whole epoch seconds. A report exactly `maxAgeSeconds`
old is fresh; one older, or stamped after `now` (negative age, which would
keep a stopped runner green once its clock runs ahead), is UNKNOWN.
```
