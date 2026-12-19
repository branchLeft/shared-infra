# Comments moved from `statusIncidents.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface ProbeResult {`)

```text
The public status page's probe-to-incident rule. Pure: a probe result goes
in and an incident transition comes out. Incidents open and close from
probe state only, never from a person or an agent. Nothing here touches a
host; the rule is rendered into the probe runner's config by a later change.
```
