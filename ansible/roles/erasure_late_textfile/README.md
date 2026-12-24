# erasure_late_textfile

Writes the erasure waiting count to node_exporter, on ops1, so the monitoring can warn the owner when an
erasure request is older than 21 days, or when the count is missing or stale.

## What it places (only while `erasure_late_textfile_enabled` is true)

- `/usr/local/sbin/branchleft-erasure-late-textfile`: a typed reader. It runs `node dist/erasure/waitingMain.js`
  in the console container (`control-plane-console-1`), with an argument list and no shell, and reads one JSON
  line: `{"waiting": N, "oldest_requested_at": S}`, the second key absent when nothing waits.
- A service and a five-minute timer (`branchleft-erasure-late-textfile.{service,timer}`).
- `branchleft_erasure_late_switch.prom` in the node_exporter textfile directory: a gauge of 1. The alert rules
  hold only while it is 1, so with the switch off neither rule can fire.

The reader writes `branchleft_erasure_waiting.prom` (the count, the oldest request time while anything waits,
and the time of the last good read). A failed read writes nothing and exits 1: the old file goes stale, and the
stale alert fires. A failed read never writes a zero.

## Switch

Off by default. Off removes what an earlier run placed, and the numbers. Switch it on only after the console
image that carries `dist/erasure/waitingMain.js` is the one the stack runs. A warning delivered before its number
exists goes off at once, which is why the switch exists.

## Alerts (hetzner/monitoring/render.ts)

- `ErasureRequestLate`: the oldest request has waited more than 21 days. Warning, by mail.
- `ErasureWaitingStale`: the last good read is older than 30 minutes, or absent, for ten minutes. Warning, by mail.

## Tests

- `tests/unit/test_erasure_late_textfile.py`: refusals write nothing and never write zero.
- `molecule/default`: runs in CI only (systemd container). Proves off, on, off again, and the reader's refusal.
