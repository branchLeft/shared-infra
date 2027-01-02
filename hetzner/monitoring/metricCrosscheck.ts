import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/** See metricCrosscheck.comments.md, block 1. */

export interface NamedSeries {
  name: string;
  labelKeys: Set<string>;
}

/** PromQL keywords that can stand alone (never followed by `(`) and so
 * would otherwise be misread as a bare metric name. Function and
 * aggregation names are excluded structurally instead -- see
 * `extractQueriedMetrics` -- because they are always call syntax. */
const PROMQL_BARE_KEYWORDS = new Set(['and', 'or', 'unless', 'bool', 'offset']);

/** See metricCrosscheck.comments.md, block 2. */
const VECTOR_MATCH_MODIFIER = /\b(?:on|ignoring|by|without|group_left|group_right)\s*\([^)]*\)/g;

function stripExprNoise(expr: string): string {
  return expr
    .replace(/"(?:[^"\\]|\\.)*"/g, '') // label-matcher / regex string literals
    .replace(/\[[^\]]*\]/g, '') // range-vector durations, e.g. [15m]
    .replace(/\boffset\s+-?[0-9][0-9a-z]*/g, ' ') // `offset 1h`, else `h` reads as a metric
    .replace(VECTOR_MATCH_MODIFIER, ' ');
}

/** See metricCrosscheck.comments.md, block 3. */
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

/** See metricCrosscheck.comments.md, block 4. */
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

/** See metricCrosscheck.comments.md, block 5. */
function labelKeysAdjacentTo(name: string, sourceText: string): Set<string> {
  const keys = new Set<string>();
  // See metricCrosscheck.comments.md, block 6.
  const pattern = new RegExp(`${name}\\{\\{(.*?)\\}\\}`, 'g');
  for (const match of sourceText.matchAll(pattern)) {
    for (const keyMatch of match[1].matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g)) {
      keys.add(keyMatch[1]);
    }
  }
  return keys;
}

/** See metricCrosscheck.comments.md, block 7. */
function stripDocstrings(sourceText: string): string {
  return sourceText.replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, '');
}

/** See metricCrosscheck.comments.md, block 8. */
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

/** See metricCrosscheck.comments.md, block 9. */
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

/** See metricCrosscheck.comments.md, block 10. */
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
  backup_worker_tenant_configured: 'backup_worker.py, in branchLeft/ghost-platform, on ops1',
  // Writers, in branchLeft/ghost-platform: infra/provisioning/scripts/backup_worker.py and
  // infra/provisioning/scripts/state_copy.py, both on ops1 (the control host); db/provision/dump_nightly.py,
  // on db1 (lock gauges under tenant="db1-all-databases", and its own status gauges). None is a collector
  // this repo can scan; render.md, "The `backup` rule group", gives the hosts.
  state_copy_last_success_timestamp_seconds: 'state_copy.py, in branchLeft/ghost-platform, on ops1',
  // Writer, in branchLeft/ghost-platform: adapters/scanning-storage. The per-incident reporting clock, one series per
  // running clock, labelled with its tenant, present from the seal until a recorded report removes it.
  scanning_storage_reporting_clock_started_timestamp_seconds:
    'scanning-storage upload adapter, in branchLeft/ghost-platform, on a site running a version that exports it',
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
  // The failed-unsafe gauge, written beside the hold gauges by the ring controller's page wrapper.
  ring_controller_tenant_failed_unsafe:
    'ring-controller failed-unsafe gauge, in branchLeft/ghost-platform services/ring-controller, on ops1',
  ring_controller_tenant_failed_unsafe_first_timestamp_seconds:
    'ring-controller failed-unsafe gauge, written beside the page; the first-raised time, kept across retries, in branchLeft/ghost-platform services/ring-controller, on ops1',
  // The mail collector's two state gauges: a textfile the mail_collector Ansible role writes on ops1 on every apply.
  mail_collector_left_running_on_older_value:
    'the mail_collector Ansible role, a textfile gauge on ops1, written on every apply',
  mail_collector_held_off:
    'the mail_collector Ansible role, a textfile gauge on ops1, written on every apply',
  // The Sweego limit readings: written on ops1 by the mail_collector_metrics role's timer.
  mail_collector_sweego_account_cap_reached:
    'the mail_collector_metrics Ansible role collector on ops1, a textfile gauge written by its timer',
  mail_collector_sweego_newsletters_oldest_wait_seconds:
    'the mail_collector_metrics Ansible role collector on ops1, a textfile gauge written by its timer',
  branchleft_mail_collector_reader_ok:
    'the mail_collector_metrics Ansible role collector on ops1, a textfile gauge written by its timer',
  branchleft_mail_collector_reader_timestamp_seconds:
    'the mail_collector_metrics Ansible role collector on ops1, a textfile gauge written by its timer',
  // The provisioning controller's stopped-run sample: one textfile gauge the pass writes on ops1 on every run.
  provisioning_controller_run_stopped:
    'the provisioning_controller_host role, its pass program (files/provisioning_controller_pass.py), a textfile gauge on ops1, rewritten on every pass',
  // The customers' server's count of sites without a mail key: a textfile the site key program writes.
  branchleft_site_mail_keys_not_registered:
    'branchleft_mail_key.py register-all, a textfile gauge on an app host, written on every apply',
  // See metricCrosscheck.comments.md, block 11.
  // The content-safety service's hash-source gauge, written by the service on ops1 as a node_exporter textfile.
  safety_hash_source_up:
    'the content-safety service, a textfile gauge on ops1 set from its own hash-source lookups (ansible/roles/safety_service)',
  safety_hash_source_expected:
    'the safety_service role, a textfile marker on ops1 written beside the gauge while the switch and the service are on (ansible/roles/safety_service)',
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
  branchleft_storage_gateway_picture_reader_up:
    'the storage_gateway Ansible role probe, a textfile gauge on the gateway host',
  branchleft_storage_gateway_picture_check:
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
  // See metricCrosscheck.comments.md, block 12.
  edge_ban_owned:
    "the edge_ban_owner Ansible role's program (branchleft_edge_ban_owner.py), a textfile gauge on edge1",
  edge_ban_owner_last_run_timestamp_seconds:
    "the edge_ban_owner Ansible role's program (branchleft_edge_ban_owner.py), a textfile gauge on edge1",
  // See metricCrosscheck.comments.md, block 13.
  control_plane_backup_last_success_timestamp_seconds:
    "the control_plane_backup Ansible role's program (branchleft_control_plane_backup.py), a textfile gauge on ops1",
  control_plane_backup_last_failure_timestamp_seconds:
    "the control_plane_backup Ansible role's program (branchleft_control_plane_backup.py mark-failed), a textfile gauge on ops1",
  control_plane_backup_enabled:
    "the control_plane_backup Ansible role's timer task (tasks/main.yml), a textfile gauge on ops1 written at every apply",
  // The erasure count, written on ops1 by the erasure_late_textfile Ansible role's program, and its switch file.
  branchleft_erasure_waiting:
    "the erasure_late_textfile Ansible role's program (branchleft_erasure_late_textfile.py), a textfile gauge on ops1",
  branchleft_erasure_oldest_requested_timestamp_seconds:
    "the erasure_late_textfile Ansible role's program (branchleft_erasure_late_textfile.py), a textfile gauge on ops1, present only while a request waits",
  branchleft_erasure_waiting_last_success_timestamp_seconds:
    "the erasure_late_textfile Ansible role's program (branchleft_erasure_late_textfile.py), a textfile gauge on ops1",
  branchleft_erasure_late_switch:
    "the erasure_late_textfile Ansible role's switch file (tasks/main.yml), a textfile gauge on ops1 present only while the switch is on",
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
  // The sealed-value refusal gauge: the host_age_identity Ansible role writes one line per listed value
  // (templates/sealed-values.prom.j2) to the exporter's textfile folder on each host that holds sealed
  // values. The writer is a role template, not a Python collector under this root, so nothing here can scan it.
  branchleft_sealed_value_refused:
    'the host_age_identity Ansible role (templates/sealed-values.prom.j2), a textfile gauge on each host that holds sealed values',
  // See metricCrosscheck.comments.md, block 14.
  ghost_release_watcher_last_success_timestamp_seconds:
    'the release watcher, services/release-watcher in branchLeft/ghost-platform, scraped by the release_watcher job from the state/release-watcher branch (no source under this root to check against)',
  // The demo lifecycle heartbeat: written by the demo lifecycle worker (services/broker, controlPlaneDemoLifecycle.ts)
  // to branchleft_demo_lifecycle.prom in its state directory. Wiring that directory to node_exporter is not in this repo.
  branchleft_demo_lifecycle_last_pass_timestamp_seconds:
    'the demo lifecycle worker heartbeat, services/broker src/controlPlaneDemoLifecycle.ts in branchLeft/ghost-platform (textfile, node job)',
  // The free-slot count in the same heartbeat file (0 means every candidate slot is held).
  branchleft_demo_lifecycle_free_slots:
    'the demo lifecycle worker heartbeat, services/broker src/controlPlaneDemoLifecycle.ts in branchLeft/ghost-platform (textfile, node job)',
  // The unhealthy-slot count in the same heartbeat file (candidate slots the broker does not answer healthy).
  branchleft_demo_lifecycle_unhealthy_slots:
    'the demo lifecycle worker heartbeat, services/broker src/controlPlaneDemoLifecycle.ts in branchLeft/ghost-platform (textfile, node job)',
  ghost_platform_release_held_info:
    'promote-candidate in branchLeft/ghost-platform, written to the state/release-held branch and scraped by the release_held job (no source under this root to check against)',
  secret_alert_pager_last_success_timestamp_seconds:
    'the secret-alert pager on ops1 (ghost-platform-docs 36-secret-alert-pager-trigger), written to a node_exporter textfile in the textfile directory on ops1 at the end of each successful run (no source under this root to check against)',
  ghost_platform_rollout_stopped:
    'the provisioning controller 0.4.0 rollout pass, written to its metricsFile in the node_exporter textfile directory on ops1 (no source under this root to check against)',
  ghost_platform_rollout_stopped_first_timestamp_seconds:
    'the provisioning controller 0.4.0 rollout pass, written beside the rollout-stopped gauge; the first-stopped time, kept across passes (no source under this root to check against)',
  ghost_platform_release_held_timestamp_seconds:
    'promote-candidate in branchLeft/ghost-platform, written beside the held-release gauge on the state/release-held branch and scraped by the release_held job; the first-held time of the version, kept across nightly reruns (no source under this root to check against)',
  // The slot gauge is a node_exporter textfile on each app host, read by the node job. The newest-image
  // gauge is written by the image push onto the state/tenant-image branch.
  branchleft_slot_image_info:
    'the slot image textfile role, ansible/roles/slot_image_textfile, one series per tenant stack on each app host (node job)',
  ghost_platform_tenant_image_info:
    'the newest attested tenant image, written by ghost-platform scripts/tenant_image_gauge.py to tenant-image.prom on the state/tenant-image branch, scraped by the tenant_image job',
  scanning_storage_unconfigured_instances:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_metrics_written_timestamp_seconds:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_uploads_refused_total:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  scanning_storage_verdict_errors_total:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md)",
  // The tenant metrics reader's own heartbeat and per-volume state, written by
  // ansible/roles/node_exporter/files/branchleft_tenant_metrics_reader.py on each app host.
  branchleft_tenant_metrics_reader_run_timestamp_seconds:
    'the tenant metrics reader, ansible/roles/node_exporter/files/branchleft_tenant_metrics_reader.py, on each host the node_exporter role runs on',
  branchleft_tenant_mail_held:
    'the tenant mail reader, ansible/roles/node_exporter/files/branchleft_tenant_mail_reader.py, on each app host that holds tenant sites',
  branchleft_tenant_public_open:
    'the tenant public reader, ansible/roles/node_exporter/files/branchleft_tenant_public_reader.py, on the edge that publishes tenant names',
  branchleft_tenant_public_reader_run_timestamp_seconds:
    'the tenant public reader, ansible/roles/node_exporter/files/branchleft_tenant_public_reader.py, on the edge that publishes tenant names',
  branchleft_tenant_mail_reader_read_failed:
    'the tenant mail reader, ansible/roles/node_exporter/files/branchleft_tenant_mail_reader.py, on each app host that holds tenant sites',
  branchleft_tenant_public_reader_read_failed:
    'the tenant public reader, ansible/roles/node_exporter/files/branchleft_tenant_public_reader.py, on the edge that publishes tenant names',
  branchleft_tenant_mail_reader_run_timestamp_seconds:
    'the tenant mail reader, ansible/roles/node_exporter/files/branchleft_tenant_mail_reader.py, on each host the node_exporter role runs on',
  branchleft_tenant_metrics_file_state:
    'the tenant metrics reader, ansible/roles/node_exporter/files/branchleft_tenant_metrics_reader.py, on each host the node_exporter role runs on',
  scanning_storage_freeze_incomplete_total:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md), through the tenant metrics reader",
  scanning_storage_held_stuck:
    "the scanning storage adapter's textfile export, branchLeft/ghost-platform (src/metrics.md), through the tenant metrics reader",
};

/** See metricCrosscheck.comments.md, block 15. */
export function findUncoveredMetricNames(
  queried: ReadonlyMap<string, ReadonlySet<string>>,
  emitted: ReadonlyMap<string, ReadonlySet<string>>,
  external: Readonly<Record<string, string>>
): string[] {
  return [...queried.keys()].filter((name) => !emitted.has(name) && !(name in external)).sort();
}

/** See metricCrosscheck.comments.md, block 16. */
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
