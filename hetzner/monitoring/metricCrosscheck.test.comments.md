# Comments moved from `metricCrosscheck.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const source = [`)

```text
A module or function docstring documenting example output is never
executed as exposition text -- unlike the list-literal shape above,
this is text a reader sees, not text node_exporter ever scrapes. The
real declaration below is on its own line, the shape this codebase's
collectors actually use (see collect_snds_metrics.py).
```

## Block 2 (above `describe('the join catches a collector metric renamed out from under ...`)

```text
The sabotage the issue hands over, reproduced mechanically rather than
described: a collector's real emitted name renamed everywhere in its own
source, with the rule that queries it left untouched. Uses the same
`findUncoveredMetricNames` the real integration check below calls, so
this is not a parallel claim about the mechanism -- it is the mechanism.
```

## Block 3 (above `describe('metric name crosscheck against every collector this repo ow...`)

```text
The real, present-day check. `renderAlertRules()` -- not the committed
`alerts.yml` -- is the authoritative source of queried names: it is the
hand-authored generator, and `render.test.ts` already proves the
committed file is byte-identical to its output, so reading the file here
would just repeat that proof rather than add one. `findCollectorPythonFiles`
scans this directory rather than the whole repo: every collector this
stack owns lives under `hetzner/monitoring`, per its own `stack/`
layout.

No `.py` file under this directory declares a `# TYPE` line today -- every
metric these rules query is emitted by a third-party binary (node_exporter,
mysqld_exporter, blackbox_exporter, Caddy, Alertmanager, Stalwart), listed
and reasoned in `EXTERNAL_METRICS`. This assertion is real and will start
covering a genuine local collector -- proven mechanically above, not
merely claimed -- the moment one lands here with a `# TYPE` line of its
own; it is not a placeholder waiting on that.
```
