# Comments moved from `metricCrosscheck.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface NamedSeries {`)

```text
Cross-checks the metric names an alert rule expression queries against
the metric names a collector this repo owns actually emits -- catching
a rule and its collector each internally consistent yet disagreeing on
a name, a failure otherwise silent in production (a broken selector
returns no results, which reads exactly like "nothing is wrong").
See metricCrosscheck.md for the full design and disclosed limitations.
```

## Block 2 (above `function stripExprNoise(expr: string): string {`)

```text
Vector-matching modifiers whose parenthesised argument names labels, not
a metric or a value -- `on(ip)`, `by(job)`, `without(instance)`,
`ignoring(x)`, `group_left(x)`, `group_right(x)`. The whole span is
stripped before metric-name extraction so its arguments are never misread
as bare metric names.
```

## Block 3 (above `export function extractQueriedMetrics(expr: string): NamedSeries[] {`)

```text
Parses one PromQL expression into the set of metric names it queries and,
per name, the label keys a selector constrained it by. A name with no
`{...}` of its own still appears, with an empty label-key set.
```

## Block 4 (above `export function extractExprValues(rulesYamlText: string): string[] {`)

```text
Extracts every `expr:` value from a rendered alert-rules YAML document
(i.e. `renderAlertRules()`'s own output), including a folded (`>-`) or
literal (`|-`) block scalar spanning several lines. A small hand-rolled
reader rather than a YAML library: this project has never taken a YAML
dependency, and the shape read here is exactly the shape `renderAlertRules`
itself produces -- the same discipline `render.test.ts` already relies on
by comparing that function's output to a committed file with no parser in
between.
```

## Block 5 (above `function labelKeysAdjacentTo(name: string, sourceText: string): Set<s...`)

```text
The label keys a collector's own source uses on a value-emitting line for
`name` -- matched on `name{{...}}`, the doubled-brace shape an f-string
literal produces for a real (single-braced, at scrape time) Prometheus
label list, with no space between the metric name and the opening brace,
matching the exposition format itself. A metric with no such line (no
labels of its own) yields an empty set, correctly.
```

## Block 6 (above `for (const match of sourceText.matchAll(pattern)) {`)

```text
Non-greedy up to the first literal `}}`, not a `[^}]*` character class:
a real label value routinely carries its own single-brace interpolation
(an f-string's `{row.region}`), and a class that excludes `}` entirely
would stop at that inner brace instead of the outer pair closing the
label list.
```

## Block 7 (above `function stripDocstrings(sourceText: string): string {`)

```text
Removes every triple-quoted string span (`"""..."""` / `'''...'''`) before
`# TYPE` scanning. This codebase's docstrings are exclusively
triple-quoted -- a collector's real exposition text lives in
single-quoted string literals inside a list that gets joined and written
(see `render_prometheus_text` in `collect_snds_metrics.py`) -- so this
removes documentation examples without touching any real declaration. It
does not remove a single-quoted string sitting in genuinely dead code;
see this module's docstring for that residual limitation.
```

## Block 8 (above `export function extractEmittedMetrics(sourceText: string): NamedSerie...`)

```text
The metric names a single collector script's source declares, each with
the label keys it emits that name under. Reads only `# TYPE` lines to
decide which names this file emits -- deliberately not the value-emitting
lines, so a rename that only touches the value line (and not its own
`# TYPE`/`# HELP` pair) is a different, already-invalid exposition
document, not something this function needs to special-case.
```

## Block 9 (above `export function findCollectorPythonFiles(rootDir: string): string[] {`)

```text
Every non-test `.py` file beneath `rootDir` -- the convention this module
uses to mean "a collector this repo owns", never a specific filename. A
file is excluded as a test, not a collector, the same way
`.claude/delivery-paths.json`'s exclude list treats `test_*.py`: changing
one alters no exposition output.
```

## Block 10 (above `export const EXTERNAL_METRICS: Readonly<Record<string, string>> = {`)

```text
Metric names this repo's alert rules query but does not own the source
of -- reasoned individually, never a wholesale copy of `alerts.yml`'s
query list. See metricCrosscheck.md#external_metrics.
```

## Block 11 (above `branchleft_storage_gateway_up:`)

```text
The storage gateway host's probe, a program the storage_gateway Ansible role installs
(ansible/roles/storage_gateway/files/storage_gateway_probe.py) that writes these gauges to the
textfile directory the host's node_exporter reads. It is a program in a role, not a collector
under this root, so nothing here can scan it; a unit test in the role pins every name below to
the probe's own output.
```

## Block 12 (above `edge_ban_owned:`)

```text
The edge ban classifier's two textfile metrics, written on edge1 by the program the
edge_ban_owner Ansible role installs (ansible/roles/edge_ban_owner/files): one `owned`
sample per ban, labelled with the scenario and never an address, and the time of its last
run. The program lives outside this directory, so nothing here can scan it; a unit test in
the role pins both names to the rules' expressions in alerts.yml.
```

## Block 13 (above `control_plane_backup_last_success_timestamp_seconds:`)

```text
The control-plane backup's two textfile gauges, written on ops1 by the program the
control_plane_backup Ansible role installs (ansible/roles/control_plane_backup/files): the success
times by its `run`, the failure time by its `mark-failed`, which the service's OnFailure= starts.
The program lives outside this directory, so nothing here can scan it; a unit test in the role
pins both names, and the stage label values, to the rules' expressions in alerts.yml.
```

## Block 14 (above `ghost_release_watcher_last_success_timestamp_seconds:`)

```text
The scanning storage adapter's textfile export, written by each tenant's
Ghost process on its app host. Names and label values are the contract in
branchLeft/ghost-platform adapters/scanning-storage/src/metrics.md; the
source is JavaScript in another repository, so nothing here can scan it.
The release watcher's poll-age gauge, written by services/release-watcher in
branchLeft/ghost-platform (core.render_age_metric) and committed by a
scheduled GitHub Actions run to release-watcher.prom on the state/release-watcher
branch, which the release_watcher scrape job reads. Python, but in another repository.
```

## Block 15 (above `export function findUncoveredMetricNames(`)

```text
The queried metric names with no emitter: neither a collector under the
scanned root nor a reasoned entry in `external`. Non-empty means an alert
rule queries a name that production will never see a sample for.
```

## Block 16 (above `export function findUnemittedLabelKeys(`)

```text
For every queried metric this repo does own the emission of (i.e. present
in `emitted`), the label keys a rule selects on that the collector never
emits for that metric. A metric absent from `emitted` (third-party, or
already reported by `findUncoveredMetricNames`) is out of scope here --
this repo has no source to check a third-party exporter's label set
against. Deliberately name-only beyond that: a label whose emitted VALUES
never match a selector's pattern (the `remote_ip`/IPv6 shape) is a live
failure mode this cannot see, since values are only known at scrape time.
```

## Block 17 (above `branchleft_media_backup_enabled:`)

```text
The weekly media backup's two textfile gauges, written on ops1 by the program the media_backup
Ansible role installs (ansible/roles/media_backup/files/media_backup_metrics.py): the switch by its
`switch`, the success time by its `success`, which the service's OnSuccess= starts. The program lives
outside this directory, so nothing here can scan it; the role's unit tests pin both names to the rule's
expression in alerts.yml.
```
