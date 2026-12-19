# Comments moved from `dashboards.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/** The directory the dashboard files are committed in, beside the pr...`)

```text
Reads the Grafana dashboards committed under
`stack/grafana/provisioning/dashboard-json` and names every query they run,
so `dashboards.test.ts` can hold each one to a series a rule or an exporter
really emits. See dashboards.md for the design and what it cannot see.
```

## Block 2 (above `export function extractRuleEmittedSeries(rulesYamlText: string): Set<...`)

```text
The series Prometheus itself writes for every alerting rule, and the names
of any recording rules, read from a rendered rules document: `ALERTS` and
`ALERTS_FOR_STATE` exist exactly when at least one `alert:` does, and a
`record:` rule's name is a series it writes.
```

## Block 3 (above `export const DASHBOARD_EXTERNAL_METRICS: Readonly<Record<string, stri...`)

```text
Metric names the dashboards query that no alert rule does, and that this
repo does not own the source of: each is written by a third-party exporter
or by Caddy, so a rename can only come from upstream. Reasoned per entry, and
never a copy of the alert rules' own `EXTERNAL_METRICS`, which the test adds.
```
