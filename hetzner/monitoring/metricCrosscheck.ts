import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Cross-checks the metric names an alert rule expression queries against
 * the metric names a collector this repo owns actually emits -- catching
 * a rule and its collector each internally consistent yet disagreeing on
 * a name, a failure otherwise silent in production (a broken selector
 * returns no results, which reads exactly like "nothing is wrong").
 * See metricCrosscheck.md for the full design and disclosed limitations.
 */

export interface NamedSeries {
  name: string;
  labelKeys: Set<string>;
}

/** PromQL keywords that can stand alone (never followed by `(`) and so
 * would otherwise be misread as a bare metric name. Function and
 * aggregation names are excluded structurally instead -- see
 * `extractQueriedMetrics` -- because they are always call syntax. */
const PROMQL_BARE_KEYWORDS = new Set(['and', 'or', 'unless', 'bool', 'offset']);

/** Vector-matching modifiers whose parenthesised argument names labels, not
 * a metric or a value -- `on(ip)`, `by(job)`, `without(instance)`,
 * `ignoring(x)`, `group_left(x)`, `group_right(x)`. The whole span is
 * stripped before metric-name extraction so its arguments are never misread
 * as bare metric names. */
const VECTOR_MATCH_MODIFIER = /\b(?:on|ignoring|by|without|group_left|group_right)\s*\([^)]*\)/g;

function stripExprNoise(expr: string): string {
  return expr
    .replace(/"(?:[^"\\]|\\.)*"/g, '') // label-matcher / regex string literals
    .replace(/\[[^\]]*\]/g, '') // range-vector durations, e.g. [15m]
    .replace(/\boffset\s+-?[0-9][0-9a-z]*/g, ' ') // `offset 1h`, else `h` reads as a metric
    .replace(VECTOR_MATCH_MODIFIER, ' ');
}

/**
 * Parses one PromQL expression into the set of metric names it queries and,
 * per name, the label keys a selector constrained it by. A name with no
 * `{...}` of its own still appears, with an empty label-key set.
 */
export function extractQueriedMetrics(expr: string): NamedSeries[] {
  let text = stripExprNoise(expr);
  const byName = new Map<string, Set<string>>();

  // Selector form: name{labels}. Captured first and collapsed to the bare
  // name so the pass below never has to special-case braces.
  text = text.replace(
    /([a-zA-Z_:][a-zA-Z0-9_:]*)\{([^}]*)\}/g,
    (_full, name: string, labels: string) => {
      const keys = byName.get(name) ?? new Set<string>();
      for (const keyMatch of labels.matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|=|!=)/g)) {
        keys.add(keyMatch[1]);
      }
      byName.set(name, keys);
      return ` ${name} `;
    }
  );

  // Bare form: any remaining identifier that is not a function/aggregation
  // call (always immediately followed by `(`) and not a PromQL keyword is a
  // metric name with no label constraint of its own.
  for (const match of text.matchAll(/[a-zA-Z_:][a-zA-Z0-9_:]*/g)) {
    const name = match[0];
    // An aggregation may name its grouping before its argument (`avg by (x)
    // (...)`), so a name followed by `by` or `without` is an operator too.
    const after = text.slice(match.index + name.length);
    const isCall = /^\s*\(/.test(after) || /^\s+(by|without)\b/.test(after);
    if (isCall || PROMQL_BARE_KEYWORDS.has(name)) continue;
    if (!byName.has(name)) byName.set(name, new Set());
  }

  return [...byName.entries()].map(([name, labelKeys]) => ({ name, labelKeys }));
}

/**
 * Extracts every `expr:` value from a rendered alert-rules YAML document
 * (i.e. `renderAlertRules()`'s own output), including a folded (`>-`) or
 * literal (`|-`) block scalar spanning several lines. A small hand-rolled
 * reader rather than a YAML library: this project has never taken a YAML
 * dependency, and the shape read here is exactly the shape `renderAlertRules`
 * itself produces -- the same discipline `render.test.ts` already relies on
 * by comparing that function's output to a committed file with no parser in
 * between.
 */
export function extractExprValues(rulesYamlText: string): string[] {
  const lines = rulesYamlText.split('\n');
  const exprs: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const match = /^(\s*)expr:\s*(.*)$/.exec(lines[i]);
    if (!match) continue;
    const indent = match[1].length;
    const rest = match[2].trim();
    if (rest === '>-' || rest === '>' || rest === '|-' || rest === '|') {
      const parts: string[] = [];
      let j = i + 1;
      while (j < lines.length) {
        const next = lines[j];
        if (next.trim() === '') break;
        const nextIndent = next.length - next.trimStart().length;
        if (nextIndent <= indent) break;
        parts.push(next.trim());
        j++;
      }
      exprs.push(parts.join(' '));
    } else {
      exprs.push(rest);
    }
  }
  return exprs;
}

/**
 * The metric names (and, per name, the label keys used against them
 * anywhere) queried across every `expr:` in a rendered alert-rules document.
 */
export function extractAllQueriedMetrics(rulesYamlText: string): Map<string, Set<string>> {
  const result = new Map<string, Set<string>>();
  for (const expr of extractExprValues(rulesYamlText)) {
    for (const { name, labelKeys } of extractQueriedMetrics(expr)) {
      const keys = result.get(name) ?? new Set<string>();
      for (const key of labelKeys) keys.add(key);
      result.set(name, keys);
    }
  }
  return result;
}

// An optional leading quote: the `# TYPE` marker is not a Python comment in
// a collector like this -- it is exposition-format text the script writes,
// so in the source it sits inside a string literal (`"# TYPE name gauge"`),
// one quote character ahead of the `#` a real Prometheus scrape would see.
const TYPE_DECLARATION = /^\s*['"]?#\s*TYPE\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\s+\S+/;

/** The label keys a collector's own source uses on a value-emitting line for
 * `name` -- matched on `name{{...}}`, the doubled-brace shape an f-string
 * literal produces for a real (single-braced, at scrape time) Prometheus
 * label list, with no space between the metric name and the opening brace,
 * matching the exposition format itself. A metric with no such line (no
 * labels of its own) yields an empty set, correctly. */
function labelKeysAdjacentTo(name: string, sourceText: string): Set<string> {
  const keys = new Set<string>();
  // Non-greedy up to the first literal `}}`, not a `[^}]*` character class:
  // a real label value routinely carries its own single-brace interpolation
  // (an f-string's `{row.region}`), and a class that excludes `}` entirely
  // would stop at that inner brace instead of the outer pair closing the
  // label list.
  const pattern = new RegExp(`${name}\\{\\{(.*?)\\}\\}`, 'g');
  for (const match of sourceText.matchAll(pattern)) {
    for (const keyMatch of match[1].matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g)) {
      keys.add(keyMatch[1]);
    }
  }
  return keys;
}

/**
 * Removes every triple-quoted string span (`"""..."""` / `'''...'''`) before
 * `# TYPE` scanning. This codebase's docstrings are exclusively
 * triple-quoted -- a collector's real exposition text lives in
 * single-quoted string literals inside a list that gets joined and written
 * (see `render_prometheus_text` in `collect_snds_metrics.py`) -- so this
 * removes documentation examples without touching any real declaration. It
 * does not remove a single-quoted string sitting in genuinely dead code;
 * see this module's docstring for that residual limitation.
 */
function stripDocstrings(sourceText: string): string {
  return sourceText.replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, '');
}

/**
 * The metric names a single collector script's source declares, each with
 * the label keys it emits that name under. Reads only `# TYPE` lines to
 * decide which names this file emits -- deliberately not the value-emitting
 * lines, so a rename that only touches the value line (and not its own
 * `# TYPE`/`# HELP` pair) is a different, already-invalid exposition
 * document, not something this function needs to special-case.
 */
export function extractEmittedMetrics(sourceText: string): NamedSeries[] {
  const withoutDocstrings = stripDocstrings(sourceText);
  const names = new Set<string>();
  for (const line of withoutDocstrings.split('\n')) {
    const match = TYPE_DECLARATION.exec(line);
    if (match) names.add(match[1]);
  }
  return [...names].map((name) => ({
    name,
    labelKeys: labelKeysAdjacentTo(name, withoutDocstrings),
  }));
}

/** Every non-test `.py` file beneath `rootDir` -- the convention this module
 * uses to mean "a collector this repo owns", never a specific filename. A
 * file is excluded as a test, not a collector, the same way
 * `.claude/delivery-paths.json`'s exclude list treats `test_*.py`: changing
 * one alters no exposition output. */
export function findCollectorPythonFiles(rootDir: string): string[] {
  const results: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.name.endsWith('.py')) continue;
      if (entry.name.startsWith('test_') || entry.name.endsWith('_test.py')) continue;
      results.push(full);
    }
  };
  walk(rootDir);
  return results;
}

/** Every metric name and label-key set emitted by the non-test `.py` files
 * beneath `rootDir`. */
export function emittedMetricsUnder(rootDir: string): Map<string, Set<string>> {
  const result = new Map<string, Set<string>>();
  for (const file of findCollectorPythonFiles(rootDir)) {
    for (const { name, labelKeys } of extractEmittedMetrics(readFileSync(file, 'utf8'))) {
      const keys = result.get(name) ?? new Set<string>();
      for (const key of labelKeys) keys.add(key);
      result.set(name, keys);
    }
  }
  return result;
}

/**
 * Metric names this repo's alert rules query but does not own the source
 * of -- reasoned individually, never a wholesale copy of `alerts.yml`'s
 * query list. See metricCrosscheck.md#external_metrics.
 */
export const EXTERNAL_METRICS: Readonly<Record<string, string>> = {
  up: 'built into Prometheus itself, for every scrape target',
  probe_success: 'blackbox_exporter',
  probe_ssl_earliest_cert_expiry: 'blackbox_exporter',
  caddy_rate_limit_declined_requests_total: "Caddy's own rate-limit module",
  // The caddy-crowdsec-bouncer module inside the edge's Caddy (v0.15.0,
  // internal/metrics); present only while the Caddyfile sets
  // `enable_caddy_metrics`, which render.test.ts in hetzner/edge asserts.
  crowdsec_appsec_lapi_requests_failures_total:
    "the caddy-crowdsec-bouncer module in edge1's Caddy (the caddy scrape job)",
  // Its name, labels and that it leaves out simulated decisions are asserted
  // against a running CrowdSec by hetzner/edge/test_crowdsec_replay.py.
  cs_active_decisions: "CrowdSec's Local API, on edge1 (the crowdsec scrape job)",
  node_memory_MemAvailable_bytes: 'node_exporter',
  node_memory_MemTotal_bytes: 'node_exporter',
  node_filesystem_avail_bytes: 'node_exporter',
  node_filesystem_size_bytes: 'node_exporter',
  node_cpu_seconds_total:
    'node_exporter (cpu collector, on by default; the role sets no collector flags)',
  // The systemd collector, limited to the compose template's instances and with the restart counter on,
  // by hetzner/provision/node-exporter.service (held by ansible/roles/node_exporter/tests/unit).
  node_systemd_unit_state: 'node_exporter systemd collector, on app1, db1 and ops1 (not edge1)',
  node_systemd_service_restart_total:
    'node_exporter systemd collector with --collector.systemd.enable-restarts-metrics, on app1, db1 and ops1 (not edge1)',
  mysql_global_status_threads_connected: 'mysqld_exporter, on db1',
  mysql_global_variables_max_connections: 'mysqld_exporter, on db1',
  mysql_up: 'mysqld_exporter, on db1',
  // Read through db1's tunnel; names confirmed against a live v0.20.0 scrape.
  mysql_slave_status_slave_io_running: 'mysqld_exporter v0.20.0, on db-t1',
  mysql_slave_status_slave_sql_running: 'mysqld_exporter v0.20.0, on db-t1',
  mysql_slave_status_seconds_behind_master: 'mysqld_exporter v0.20.0, on db-t1',
  delivery_dsn_perm_fail: "Stalwart's own Prometheus exporter, on mx1",
  delivery_rcpt_to_rejected: "Stalwart's own Prometheus exporter, on mx1",
  delivery_completed: "Stalwart's own Prometheus exporter, on mx1",
  delivery_dsn_temp_fail: "Stalwart's own Prometheus exporter, on mx1",
  queue_rescheduled: "Stalwart's own Prometheus exporter, on mx1",
  alertmanager_notifications_failed_total: 'built into Alertmanager itself',
  backup_worker_last_success_timestamp_seconds:
    "the tenant backup worker's own textfile-collector export, backup_worker.py in branchLeft/ghost-platform, on ops1 " +
    '(no source under this root to check against -- this repo only renders the rule).',
  // Writers, in branchLeft/ghost-platform: infra/provisioning/scripts/backup_worker.py and
  // infra/provisioning/scripts/state_copy.py, both on ops1 (the control host); db/provision/dump_nightly.py,
  // on db1 (lock gauges under tenant="db1-all-databases", and its own status gauges). None is a collector
  // this repo can scan; render.md, "The `backup` rule group", gives the hosts.
  state_copy_last_success_timestamp_seconds: 'state_copy.py, in branchLeft/ghost-platform, on ops1',
  // PROPOSED contract, not yet exported: the safety service's per-incident reporting clock. One series per running clock,
  // labelled with its tenant, present from the seal until a recorded report removes it. No producer on main yet.
  scanning_storage_reporting_clock_started_timestamp_seconds:
    'proposed: scanning-storage adapter in branchLeft/ghost-platform, once the clock is exported (no producer yet)',
  state_copy_bucket_configured: 'state_copy.py, in branchLeft/ghost-platform, on ops1',
  backup_worker_lock_wait_seconds:
    'backup_worker.py, in branchLeft/ghost-platform, on ops1; dump_nightly.py, on db1',
  backup_worker_lock_aborts_total:
    'backup_worker.py, in branchLeft/ghost-platform, on ops1; dump_nightly.py, on db1',
  // The pager gauge, written by the monitoring_stack Ansible role (ansible/roles/monitoring_stack)
  // to the textfile directory the stack's node-exporter reads. The writer is a role task,
  // not a Python collector under this root, so nothing here can scan it; a unit test in the
  // role pins the name to this rule's expression.
  branchleft_pager_route_configured:
    'the monitoring_stack Ansible role, a textfile gauge on the monitoring host',
  // The restore drill's failure mark: the textfile collector's own per-file mtime of a file the
  // backup_restore Ansible role's OnFailure= unit touches. The collector is node_exporter, and the
  // writer is a systemd unit, so nothing under this root can scan either.
  node_textfile_mtime_seconds:
    "node_exporter's textfile collector; the file is touched by the backup_restore Ansible role's OnFailure unit, on ops1",
  restore_drill_last_run_timestamp_seconds:
    'restore_drill.py, in branchLeft/ghost-platform infra/provisioning/scripts, on ops1',
  // The ring controller's hold gauges: textfile files its hold sink writes to the gauge directory
  // node_exporter reads on ops1. The writer is in branchLeft/ghost-platform services/ring-controller.
  ring_controller_hold_open:
    'ring-controller hold sink, in branchLeft/ghost-platform services/ring-controller, on ops1',
  ring_controller_hold_unfiled_age_seconds:
    'ring-controller hold sink, in branchLeft/ghost-platform services/ring-controller, on ops1',
  ring_controller_hold_records_unreadable:
    'ring-controller hold sink, in branchLeft/ghost-platform services/ring-controller, on ops1',
  // The storage gateway host's probe, a program the storage_gateway Ansible role installs
  // (ansible/roles/storage_gateway/files/storage_gateway_probe.py) that writes these gauges to the
  // textfile directory the host's node_exporter reads. It is a program in a role, not a collector
  // under this root, so nothing here can scan it; a unit test in the role pins every name below to
  // the probe's own output.
  branchleft_storage_gateway_up:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_probe_timestamp_seconds:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_window_requests:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_window_server_errors:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_window_deadline_hits:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_public_addresses:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_outside_reachable:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_spool_mounted:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  // db1's own dump and binlog shipper, written by the two scripts named
  // here to the textfile directory db1's node_exporter reads. The source
  // is branchLeft/ghost-platform's db/provision, not scannable from here.
  db_nightly_dump_last_success_timestamp_seconds:
    'dump_nightly.py, in branchLeft/ghost-platform db/provision, on db1',
  db_nightly_dump_last_run_success:
    'dump_nightly.py, in branchLeft/ghost-platform db/provision, on db1',
  db_binlog_ship_last_success_timestamp_seconds:
    'ship_binlogs.py, in branchLeft/ghost-platform db/provision, on db1',
  // The edge ban classifier's two textfile metrics, written on edge1 by the program the
  // edge_ban_owner Ansible role installs (ansible/roles/edge_ban_owner/files): one `owned`
  // sample per ban, labelled with the scenario and never an address, and the time of its last
  // run. The program lives outside this directory, so nothing here can scan it; a unit test in
  // the role pins both names to the rules' expressions in alerts.yml.
  edge_ban_owned:
    "the edge_ban_owner Ansible role's program (branchleft_edge_ban_owner.py), a textfile gauge on edge1",
  edge_ban_owner_last_run_timestamp_seconds:
    "the edge_ban_owner Ansible role's program (branchleft_edge_ban_owner.py), a textfile gauge on edge1",
  // The control-plane backup's two textfile gauges, written on ops1 by the program the
  // control_plane_backup Ansible role installs (ansible/roles/control_plane_backup/files): the success
  // times by its `run`, the failure time by its `mark-failed`, which the service's OnFailure= starts.
  // The program lives outside this directory, so nothing here can scan it; a unit test in the role
  // pins both names, and the stage label values, to the rules' expressions in alerts.yml.
  control_plane_backup_last_success_timestamp_seconds:
    "the control_plane_backup Ansible role's program (branchleft_control_plane_backup.py), a textfile gauge on ops1",
  control_plane_backup_last_failure_timestamp_seconds:
    "the control_plane_backup Ansible role's program (branchleft_control_plane_backup.py mark-failed), a textfile gauge on ops1",
  // The binary-log pull's textfile gauges, written on ops1 by the program the binlog_pull Ansible
  // role installs (ansible/roles/binlog_pull/files): the success time and the counts the gap rule
  // reads. The program lives outside this directory, so a unit test in the role pins these names to
  // the expressions in alerts.yml.
  binlog_pull_last_success_timestamp_seconds:
    "the binlog_pull Ansible role's program (branchleft_binlog_pull.py pull), a textfile gauge on ops1",
  binlog_pull_gap_logs:
    "the binlog_pull Ansible role's program (branchleft_binlog_pull.py pull), a textfile gauge on ops1",
  binlog_pull_unshipped_logs:
    "the binlog_pull Ansible role's program (branchleft_binlog_pull.py pull), a textfile gauge on ops1",
  // The scanning storage adapter's textfile export, written by each tenant's
  // Ghost process on its app host. Names and label values are the contract in
  // branchLeft/ghost-platform adapters/scanning-storage/src/metrics.md; the
  // source is JavaScript in another repository, so nothing here can scan it.
  // The release watcher's poll-age gauge, written by services/release-watcher in
  // branchLeft/ghost-platform (core.render_age_metric) and committed by a
  // scheduled GitHub Actions run to release-watcher.prom on the state/release-watcher
  // branch, which the release_watcher scrape job reads. Python, but in another repository.
  ghost_release_watcher_last_success_timestamp_seconds:
    'the release watcher, services/release-watcher in branchLeft/ghost-platform, scraped by the release_watcher job from the state/release-watcher branch (no source under this root to check against)',
  scanning_storage_unconfigured_instances:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_metrics_written_timestamp_seconds:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_uploads_refused_total:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_verdict_errors_total:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
};

/**
 * The queried metric names with no emitter: neither a collector under the
 * scanned root nor a reasoned entry in `external`. Non-empty means an alert
 * rule queries a name that production will never see a sample for.
 */
export function findUncoveredMetricNames(
  queried: ReadonlyMap<string, ReadonlySet<string>>,
  emitted: ReadonlyMap<string, ReadonlySet<string>>,
  external: Readonly<Record<string, string>>
): string[] {
  return [...queried.keys()].filter((name) => !emitted.has(name) && !(name in external)).sort();
}

/**
 * For every queried metric this repo does own the emission of (i.e. present
 * in `emitted`), the label keys a rule selects on that the collector never
 * emits for that metric. A metric absent from `emitted` (third-party, or
 * already reported by `findUncoveredMetricNames`) is out of scope here --
 * this repo has no source to check a third-party exporter's label set
 * against. Deliberately name-only beyond that: a label whose emitted VALUES
 * never match a selector's pattern (the `remote_ip`/IPv6 shape) is a live
 * failure mode this cannot see, since values are only known at scrape time.
 */
export function findUnemittedLabelKeys(
  queried: ReadonlyMap<string, ReadonlySet<string>>,
  emitted: ReadonlyMap<string, ReadonlySet<string>>
): string[] {
  const mismatches: string[] = [];
  for (const [name, requestedKeys] of queried) {
    const emittedKeys = emitted.get(name);
    if (!emittedKeys) continue;
    for (const key of [...requestedKeys].sort()) {
      if (!emittedKeys.has(key)) mismatches.push(`${name}{${key}=...}`);
    }
  }
  return mismatches;
}
